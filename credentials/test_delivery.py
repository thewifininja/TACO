from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlsplit

from django.contrib.auth import get_user_model
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import SmtpSettings
from directory.models import DirectoryConnection, LocalGroup, LocalIdentity, RemoteGroupRule, RemoteUserGroup
from directory.providers import MockWorkspace
from directory.sync import process_one as sync_one, queue_sync
from infrastructure.models import DeploymentPolicy, FortiGate, FortiGateKeyPlacement
from infrastructure.ownership import scope

from . import delivery, psk, remote_psk
from .models import LocalPsk, PskDelivery, PskDeliverySettings, PskEvent, RemotePsk


class KeyDeliveryTests(TestCase):
    key_value = "Dummy-fixture-key-792"

    @classmethod
    def setUpTestData(cls):
        temporary = Path(cls.enterClassContext(TemporaryDirectory()))
        key = temporary / "psk.key"
        key.write_text("ab" * 32, encoding="ascii")
        cls.enterClassContext(override_settings(PSK_KEY_FILE=key))
        cls.admin = get_user_model().objects.create_superuser("delivery-admin")
        cls.staff = get_user_model().objects.create_user("delivery-staff", is_staff=True)
        cls.config = PskDeliverySettings.objects.create(pk=1, enabled=True)
        cls.relay = SmtpSettings.objects.create(
            pk=1, host="smtp.example.test", base_url="https://wifi.example.test",
            sender="wifi@example.test", recipients=["operator@example.test"],
        )
        cls.source = DirectoryConnection.objects.create(name="Dummy source", prepare_on_sync=True)
        group = RemoteUserGroup.objects.create(connection=cls.source, name="Dummy group")
        RemoteGroupRule.objects.create(group=group, source_group_id="wifi")
        queue_sync(None, cls.source.source)
        sync_one(MockWorkspace(), source=cls.source.source)
        cls.key = RemotePsk.objects.get(connection=cls.source, external_id="alex")
        remote_psk.save(cls.source.pk, "alex", cls.admin, cls.key_value, PskEvent.Action.RESET, 1)
        cls.key.refresh_from_db()
        cls.target = FortiGate.objects.create(name="Dummy gate", origin="https://gate.example.test", profile="Campus")
        cls.policy = DeploymentPolicy.objects.create(
            **scope(cls.target), name="Dummy policy", remote_group=group, vlan=217,
            group_limit=50, max_profile_groups=10, max_profile_keys=500, deliver_new_remote_keys=True,
        )
        cls.placement = FortiGateKeyPlacement.objects.create(
            **scope(cls.target), remote_key=cls.key, policy=cls.policy, group="Guest", entry="dummy-alex",
            vlan=217, deployed_revision=cls.key.revision,
        )

    def sent_token(self, recipient="alex@example.test"):
        with patch("accounts.smtp.send") as send:
            self.assertTrue(delivery.process_one())
            _, _, body, addresses = send.call_args.args
            self.assertEqual(addresses, [recipient])
            self.assertNotIn(self.key_value, body)
            token = next(urlsplit(word).fragment for word in body.split() if word.startswith("https://"))
        self.assertFalse(delivery.process_one())
        return token

    def test_onboarding_sends_once_and_public_retrieval_is_single_use_over_https(self):
        delivery.queue_first_deployments(self.policy, [self.placement])
        delivery.queue_first_deployments(self.policy, [self.placement])
        self.assertEqual(PskDelivery.objects.count(), 1)
        token = self.sent_token()
        public = Client(enforce_csrf_checks=True)
        url = reverse("psk_delivery_retrieve")
        page = public.get(url, {"token": token}, secure=True)
        self.assertNotContains(page, self.key_value)
        self.assertIsNone(PskDelivery.objects.get().redeemed_at)
        self.assertEqual(public.post(url, {"token": token}, secure=True).status_code, 403)
        valid = {"token": token, "csrfmiddlewaretoken": public.cookies["csrftoken"].value}
        response = public.post(url, valid, secure=True, HTTP_ORIGIN="https://testserver")
        self.assertContains(response, self.key_value)
        self.assertIn("no-store", response.headers["Cache-Control"])
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertNotContains(public.post(url, valid, secure=True, HTTP_ORIGIN="https://testserver"), self.key_value, status_code=410)

    def test_stale_revision_expired_links_and_disabled_delivery_cannot_reveal(self):
        delivery.queue_first_deployments(self.policy, [self.placement])
        token = self.sent_token()
        route = reverse("psk_delivery_retrieve")
        RemotePsk.objects.filter(pk=self.key.pk).update(revision=3)
        self.assertEqual(self.client.post(route, {"token": token}, secure=True).status_code, 410)
        RemotePsk.objects.filter(pk=self.key.pk).update(revision=self.key.revision)
        PskDelivery.objects.update(sent_at=timezone.now() - timedelta(hours=49))
        self.assertEqual(self.client.post(route, {"token": token}, secure=True).status_code, 410)
        PskDelivery.objects.update(sent_at=timezone.now())
        self.client.force_login(self.admin)
        self.client.post(reverse("psk_delivery_settings"), {"subject": self.config.subject, "body": self.config.body})
        self.assertEqual(PskDelivery.objects.get().status, PskDelivery.Status.CANCELED)
        self.assertEqual(self.client.post(route, {"token": token}, secure=True).status_code, 410)

    def test_manual_delivery_approval_and_retry_deduplication(self):
        url = reverse("send_remote_psk", args=[self.key.pk])
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get(url).status_code, 403)
        self.client.force_login(self.admin)
        choices = self.client.get(url).context["choices"]
        approval = {"approval": choices[0]["approval"]}
        self.assertRedirects(self.client.post(url, approval), reverse("psk_delivery_settings"))
        self.assertRedirects(self.client.post(url, approval), reverse("psk_delivery_settings"))
        self.assertEqual(PskDelivery.objects.count(), 1)
        self.sent_token()
        self.assertNotContains(self.client.get(reverse("psk_delivery_settings")), self.key_value)

    def test_local_manual_delivery_requires_verified_current_placement(self):
        group = LocalGroup.objects.create(name="Dummy local group")
        identity = LocalIdentity.objects.create(username="dummy", display_name="Dummy Local", email="dummy@example.test")
        identity.groups.add(group)
        psk.save(identity.pk, self.admin, self.key_value, PskEvent.Action.MANUAL, 0)
        key = LocalPsk.objects.get(identity=identity)
        policy = DeploymentPolicy.objects.create(
            **scope(self.target), name="Local policy", local_group=group, vlan=217,
            group_limit=50, max_profile_groups=10, max_profile_keys=500,
        )
        self.client.force_login(self.admin)
        url = reverse("send_local_psk", args=[key.pk])
        self.assertEqual(self.client.get(url).context["choices"], [])
        FortiGateKeyPlacement.objects.create(
            **scope(self.target), local_key=key, policy=policy, group="Guest", entry="dummy-local",
            vlan=217, deployed_revision=key.revision,
        )
        approval = self.client.get(url).context["choices"][0]["approval"]
        self.assertRedirects(self.client.post(url, {"approval": approval}), reverse("psk_delivery_settings"))
        token = self.sent_token("dummy@example.test")
        self.assertContains(self.client.post(reverse("psk_delivery_retrieve"), {"token": token}, secure=True), self.key_value)

    def test_template_preview_uses_dummy_data_and_test_mail_uses_admin_recipients(self):
        self.client.force_login(self.admin)
        url = reverse("psk_delivery_settings")
        values = {"subject": "Custom subject", "body": "Hi ${name}. Go to ${link}", "enabled": "on"}
        preview = self.client.post(url, {**values, "action": "preview"})
        self.assertContains(preview, "Example User")
        self.assertContains(preview, delivery.DEMO_LINK)
        self.assertNotContains(preview, self.key_value)
        self.config.refresh_from_db()
        self.assertNotEqual(self.config.subject, values["subject"])
        self.assertContains(self.client.post(url, {**values, "body": "Missing link"}), "Include")
        self.assertRedirects(self.client.post(url, values), url)
        with patch("accounts.smtp.send") as send:
            self.assertRedirects(self.client.post(reverse("psk_delivery_test")), url)
            _, title, body, recipients = send.call_args.args
            self.assertEqual(title, "[Test] Custom subject")
            self.assertIn(delivery.DEMO_LINK, body)
            self.assertEqual(recipients, self.relay.recipients)

    def test_disabled_policy_cancels_queued_automatic_delivery(self):
        delivery.queue_first_deployments(self.policy, [self.placement])
        DeploymentPolicy.objects.filter(pk=self.policy.pk).update(deliver_new_remote_keys=False)
        with patch("accounts.smtp.send") as send:
            self.assertTrue(delivery.process_one())
            send.assert_not_called()
        self.assertEqual(PskDelivery.objects.get().status, PskDelivery.Status.CANCELED)
