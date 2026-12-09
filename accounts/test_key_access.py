from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from credentials import psk, remote_psk
from credentials.models import LocalPsk, PskEvent, RemotePsk
from directory.models import DirectoryConnection, LocalIdentity, SyncRun
from directory.providers import MockWorkspace
from directory.sync import save_snapshot
from infrastructure.models import FortiGate

from .models import KeyAccess


class ScopedKeyAccessTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        key_path = Path(cls.enterClassContext(TemporaryDirectory())) / "psk-key"
        key_path.write_text((b"f" * 32).hex(), encoding="ascii")
        cls.enterClassContext(override_settings(PSK_KEY_FILE=key_path))
        users = get_user_model()
        cls.admin = users.objects.create_superuser("admin")
        cls.operator = users.objects.create_user("key-operator", is_staff=True)
        cls.access = KeyAccess.objects.create(operator=cls.operator)
        cls.local = LocalIdentity.objects.create(username="local", display_name="Local fixture")
        cls.source = DirectoryConnection.objects.create(
            name="Workspace fixture", encrypted_key=b"fixture",
            psk_generation_settings={"minimum": 20, "maximum": 20},
        )
        run = SyncRun.objects.create(source=cls.source.source, status=SyncRun.Status.SUCCEEDED)
        save_snapshot(run, MockWorkspace().fetch_snapshot())
        cls.remote = run.identities.get(external_id="alex")
        cls.target = FortiGate.objects.create(name="Fixture gate", origin="https://fortigate.example.test")
        psk.save(cls.local.pk, cls.admin, "fixture-local-passphrase", PskEvent.Action.MANUAL, 0)
        remote_psk.save(cls.source.pk, cls.remote.external_id, cls.admin, "fixture-remote-passphrase", PskEvent.Action.MANUAL, 0)

    def key_urls(self):
        key = RemotePsk.objects.get(connection=self.source, external_id=self.remote.external_id)
        return {
            "reveal_local": reverse("reveal_local_psk", args=[self.local.pk]),
            "reset_local": reverse("reset_local_psk", args=[self.local.pk]),
            "reveal_remote": reverse("reveal_remote_psk", args=[key.pk]),
            "reset_remote": reverse("reset_remote_psk", args=[self.remote.pk]),
        }

    def test_four_permissions_are_independent_on_direct_requests_and_lists(self):
        self.client.force_login(self.operator)
        routes = self.key_urls()
        for permission in routes:
            with self.subTest(permission=permission):
                KeyAccess.objects.filter(pk=self.access.pk).update(**{field: field == permission for field in routes})
                allowed = "local" if permission.endswith("local") else "remote"
                denied = "remote" if allowed == "local" else "local"
                self.assertRedirects(self.client.get(reverse("dashboard")), reverse(f"{allowed}_users"))
                response = self.client.get(reverse(f"{allowed}_users"))
                self.assertContains(response, routes[permission])
                self.assertNotContains(response, routes[("reset_" if permission.startswith("reveal") else "reveal_") + allowed])
                self.assertEqual(self.client.get(reverse(f"{denied}_users")).status_code, 403)
                for operation, url in routes.items():
                    if operation != permission:
                        response = self.client.post(url, {"revision": 1, "confirm_replace": "on"})
                        self.assertEqual(response.status_code, 403)
                    elif operation.startswith("reveal"):
                        response = self.client.post(url)
                        self.assertEqual(response.json()["key"], f"fixture-{allowed}-passphrase")
                        self.assertIn("no-store", response.headers["Cache-Control"])
                    else:
                        self.assertContains(self.client.get(url), "Replace the current key")

    def test_resets_require_confirmation_and_use_the_current_revision_and_saved_settings(self):
        KeyAccess.objects.filter(pk=self.access.pk).update(reset_local=True, reset_remote=True)
        self.client.force_login(self.operator)
        routes = self.key_urls()
        for name, model in (("local", LocalPsk), ("remote", RemotePsk)):
            url = routes[f"reset_{name}"]
            original = model.objects.get()
            missing_confirmation = self.client.post(url, {"revision": 1})
            self.assertContains(missing_confirmation, "This field is required")
            self.assertEqual(model.objects.get().revision, 1)
            with patch("credentials.psk.generate", wraps=psk.generate) as generate:
                result = self.client.post(url, {"revision": 1, "confirm_replace": "on", "minimum": 8})
                self.assertRedirects(result, reverse(f"{name}_users"))
                expected_length = 32 if name == "local" else 20
                self.assertEqual(generate.call_args.args[:2], (expected_length, expected_length))
                stale = self.client.post(url, {"revision": 1, "confirm_replace": "on"})
            self.assertContains(stale, "current PSK has changed")
            credential = model.objects.get()
            self.assertEqual(credential.revision, 2)
            self.assertNotEqual(credential.ciphertext, original.ciphertext)
            self.assertEqual(credential.constraints_revision, original.constraints_revision)

    def test_saved_remote_keys_can_be_revealed_but_not_reset_after_failed_sync(self):
        KeyAccess.objects.filter(pk=self.access.pk).update(reset_local=True, reset_remote=True, reveal_remote=True)
        self.client.force_login(self.operator)
        urls = self.key_urls()
        LocalIdentity.objects.filter(pk=self.local.pk).update(enabled=False)
        SyncRun.objects.create(source=self.source.source, status=SyncRun.Status.FAILED)
        page = self.client.get(reverse("remote_users"))
        self.assertContains(page, urls["reveal_remote"])
        self.assertNotContains(page, urls["reset_remote"])
        self.assertEqual(self.client.post(urls["reveal_remote"]).json()["key"], "fixture-remote-passphrase")
        for permission in ("reset_local", "reset_remote"):
            self.assertEqual(self.client.post(urls[permission], {"revision": 1, "confirm_replace": "on"}).status_code, 404)
        self.assertEqual(LocalPsk.objects.get().revision, 1)
        self.assertEqual(RemotePsk.objects.get().revision, 1)

    def test_scoped_user_cannot_edit_accounts_users_policies_or_do_bulk_work(self):
        KeyAccess.objects.filter(pk=self.access.pk).update(
            reveal_local=True, reset_local=True, reveal_remote=True, reset_remote=True,
        )
        self.client.force_login(self.operator)
        for route, args in (
            ("operator_new", []), ("operator_edit", [self.access.pk]), ("operators", []),
            ("local_user_new", []), ("local_user_edit", [self.local.pk]), ("local_psk", [self.local.pk]),
            ("local_user_bulk_edit", []), ("generate_remote_keys", []), ("edit_remote_psk", [self.remote.pk]),
            ("directory_sync_schedule", [self.source.pk]), ("user_groups", []), ("sync", []), ("activity", []),
            ("fortigate_policies", [self.target.pk]), ("fortigate_sync_preview", [self.target.pk]),
        ):
            with self.subTest(route=route):
                url = reverse(route, args=args)
                self.assertEqual(self.client.get(url).status_code, 403)
                self.assertEqual(self.client.post(url, {"action": "apply"}).status_code, 403)

    def test_operator_management_and_revocation(self):
        self.client.force_login(self.admin)
        create_url = reverse("operator_new")
        self.assertContains(self.client.get(create_url), "Reveal local Wi-Fi keys")
        self.assertRedirects(self.client.post(create_url, {
            "username": "helpdesk", "password1": "Fixture-dummy-72!carrot", "password2": "Fixture-dummy-72!carrot",
            "enabled": "on", "reveal_remote": "on", "is_superuser": "on",
        }), reverse("operators"))
        grant = KeyAccess.objects.get(operator__username="helpdesk")
        account = grant.operator
        self.assertTrue(account.is_staff and not account.is_superuser and grant.reveal_remote and not grant.reset_remote)
        other = self.client_class()
        self.assertTrue(other.login(username="helpdesk", password="Fixture-dummy-72!carrot"))
        self.assertRedirects(other.get(reverse("dashboard")), reverse("remote_users"))
        self.assertRedirects(self.client.post(reverse("operator_edit", args=[grant.pk]), {}), reverse("operators"))
        self.assertFalse(get_user_model().objects.get(pk=account.pk).is_active)
        self.assertEqual(other.post(self.key_urls()["reveal_remote"]).status_code, 302)

    def test_activity_records_delegated_actions_without_passphrases(self):
        KeyAccess.objects.filter(pk=self.access.pk).update(
            reveal_local=True, reset_local=True, reveal_remote=True, reset_remote=True,
        )
        self.client.force_login(self.operator)
        for operation, url in self.key_urls().items():
            if operation.startswith("reveal"):
                self.assertEqual(self.client.post(url).status_code, 200)
            else:
                self.assertEqual(self.client.post(url, {"revision": 1, "confirm_replace": "on"}).status_code, 302)
        self.client.force_login(self.admin)
        response = self.client.get(reverse("activity"), {"search": self.operator.username})
        events = {(row["activity_stream"], row["activity_action"]) for row in response.context["page"]}
        self.assertEqual(events, {
            ("local-key", "Wi-Fi key revealed"), ("remote-reveal", "Remote Wi-Fi key revealed"),
            ("local-key", "Wi-Fi key reset"), ("remote-key", "Wi-Fi key reset"),
        })
        self.assertNotContains(response, "fixture-local-passphrase")
        self.assertNotContains(response, "fixture-remote-passphrase")
