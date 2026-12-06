from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from accounts.models import SmtpSettings
from directory.local_bulk import sign_selection
from directory.models import DirectoryConnection, Identity, LocalGroup, LocalIdentity, OrgUnit, SyncRun
from infrastructure.models import DeploymentPolicy, FortiGate, FortiGateKeyPlacement, FortiGatePreviewSchedule
from infrastructure.ownership import scope

from . import delivery, psk, regeneration, remote_psk, replacement_email
from .models import LocalPsk, PskDelivery, PskDeliverySettings, PskEvent, PskRegeneration, PskReplacementEmail, RemotePsk


class RegenerationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_superuser("key-admin")
        cls.operator = get_user_model().objects.create_user("operator", is_staff=True)

    def setUp(self):
        temporary = self.enterContext(TemporaryDirectory())
        key = Path(temporary) / "psk.key"
        key.write_text("2a" * 32)
        self.enterContext(self.settings(PSK_KEY_FILE=key))
        self.client.force_login(self.admin)

    def local_key(self, name):
        user = LocalIdentity.objects.create(username=name, display_name=name)
        psk.save(user.pk, self.admin, "original-local-key", PskEvent.Action.MANUAL, 0)
        return user

    def local_preview(self, *users):
        response = self.client.post(reverse("preview_local_regeneration"), {
            "selection": sign_selection(users, self.admin),
            "bulk-psk-generation_style": "characters",
            "bulk-psk-minimum": "24", "bulk-psk-maximum": "24",
            "bulk-psk-character_sets": ["lower", "digits"],
        })
        job = PskRegeneration.objects.latest("created_at")
        self.assertRedirects(response, reverse("psk_regeneration_job", args=[job.pk]))
        return job

    def remote_key(self, source, name):
        run = SyncRun.objects.filter(source=source.source).last()
        if not run:
            run = SyncRun.objects.create(source=source.source, status=SyncRun.Status.SUCCEEDED)
        ou, _ = OrgUnit.objects.get_or_create(run=run, external_id="root", path="/")
        identity = Identity.objects.create(
            run=run, external_id=name, email=f"{name}@example.test", display_name=name, org_unit=ou,
        )
        remote_psk.save(source.pk, identity.external_id, self.admin, "original-remote-key", PskEvent.Action.MANUAL, 0)
        return RemotePsk.objects.get(connection=source, external_id=name)

    def test_local_schedule_uses_the_approved_selection_once(self):
        user = self.local_key("eligible")
        skipped = self.local_key("disabled")
        LocalIdentity.objects.filter(pk=skipped.pk).update(enabled=False)
        skipped.refresh_from_db()
        group = LocalGroup.objects.create(name="Visitors")
        user.groups.add(group)
        target = FortiGate.objects.create(name="Lab", origin="https://gate.example.test", vdom="root", profile="Guest")
        DeploymentPolicy.objects.create(
            target=target, origin=target.origin, vdom=target.vdom, profile=target.profile,
            name="Guests", local_group=group, vlan=217, group_limit=20, max_profile_groups=10, max_profile_keys=200,
        )
        job = self.local_preview(user, skipped)
        url = reverse("psk_regeneration_job", args=[job.pk])
        response = self.client.get(url)
        self.assertContains(response, "eligible")
        self.assertContains(response, "Disabled")
        self.assertNotContains(response, "original-local-key")
        self.assertFalse(regeneration.process_one())
        self.assertEqual(self.client.post(url, {"action": "run"}).status_code, 200)
        job.refresh_from_db()
        self.assertEqual(job.status, PskRegeneration.Status.DRAFT)
        when = timezone.now() + timedelta(days=1)
        response = self.client.post(url, {"action": "schedule", "confirm": "on", "run_at_iso": when.isoformat()})
        self.assertRedirects(response, url)
        job.refresh_from_db()
        self.assertEqual(job.run_at, when)
        self.assertFalse(regeneration.process_one())
        PskRegeneration.objects.filter(pk=job.pk).update(run_at=timezone.now() - timedelta(seconds=1))
        self.assertTrue(regeneration.process_one())
        self.assertFalse(regeneration.process_one())
        job.refresh_from_db()
        self.assertEqual(job.status, PskRegeneration.Status.SUCCEEDED)
        key = LocalPsk.objects.get(identity=user)
        self.assertEqual(key.revision, 2)
        self.assertEqual(len(psk.decrypt_local(key)), 24)
        self.assertNotEqual(psk.decrypt_local(key), "original-local-key")
        self.assertEqual(LocalPsk.objects.get(identity=skipped).revision, 1)
        self.assertIsNotNone(FortiGatePreviewSchedule.objects.get(target=target).change_pending_at)

    def test_job_blocks_all_writes_if_one_approved_key_changes(self):
        first, second = self.local_key("first"), self.local_key("second")
        job = self.local_preview(first, second)
        url = reverse("psk_regeneration_job", args=[job.pk])
        self.client.post(url, {"action": "run", "confirm": "on"})
        psk.save(second.pk, self.admin, "updated-before-run", PskEvent.Action.MANUAL, 1)
        self.assertTrue(regeneration.process_one())
        job.refresh_from_db()
        self.assertEqual(job.status, PskRegeneration.Status.BLOCKED)
        self.assertEqual(LocalPsk.objects.get(identity=first).revision, 1)
        self.assertEqual(psk.decrypt_local(LocalPsk.objects.get(identity=second)), "updated-before-run")

    def test_local_approval_can_override_the_preview_character_settings(self):
        user = self.local_key("eligible")
        job = self.local_preview(user)
        url = reverse("psk_regeneration_job", args=[job.pk])
        response = self.client.post(url, {
            "action": "run", "confirm": "on", "generation_mode": "custom",
            "replacement-generation_style": "characters", "replacement-minimum": 16,
            "replacement-maximum": 16, "replacement-character_sets": ["digits"],
        })
        self.assertRedirects(response, url)
        self.assertTrue(regeneration.process_one())
        self.assertRegex(psk.decrypt_local(LocalPsk.objects.get(identity=user)), r"^[0-9]{16}$")
        self.assertContains(self.client.get(url), "16 characters")

    def test_remote_filters_and_new_equivalent_snapshot_keep_the_same_identity(self):
        source = DirectoryConnection.objects.create(name="Workspace")
        key = self.remote_key(source, "selected")
        other = self.remote_key(source, "other")
        response = self.client.post(reverse("remote_users") + "?q=selected", {"action": "preview_regeneration"})
        job = PskRegeneration.objects.get()
        url = reverse("psk_regeneration_job", args=[job.pk])
        self.assertRedirects(response, url)
        self.assertEqual([target["key"] for target in job.plan["targets"]], [key.pk])
        self.client.post(url, {"action": "run", "confirm": "on"})
        run = SyncRun.objects.create(source=source.source, status=SyncRun.Status.SUCCEEDED)
        ou = OrgUnit.objects.create(run=run, external_id="root", path="/")
        Identity.objects.create(
            run=run, external_id="selected", display_name="selected", email="selected@example.test", org_unit=ou,
        )
        self.assertTrue(regeneration.process_one())
        key.refresh_from_db()
        other.refresh_from_db()
        self.assertEqual((key.revision, other.revision), (2, 1))
        self.assertNotEqual(remote_psk.decrypt(key), "original-remote-key")

    def test_canceled_jobs_never_run_and_operators_cannot_approve(self):
        user = self.local_key("eligible")
        job = self.local_preview(user)
        url = reverse("psk_regeneration_job", args=[job.pk])
        self.client.force_login(self.operator)
        self.assertEqual(self.client.post(url, {"action": "run", "confirm": "on"}).status_code, 403)
        self.client.force_login(self.admin)
        self.client.post(url, {"action": "run", "confirm": "on"})
        self.client.post(url, {"action": "cancel"})
        self.assertFalse(regeneration.process_one())
        job.refresh_from_db()
        self.assertEqual(job.status, PskRegeneration.Status.CANCELED)
        self.assertEqual(LocalPsk.objects.get(identity=user).revision, 1)

    def test_local_list_has_direct_preview_and_can_cancel_before_approval(self):
        identity = self.local_key("eligible")
        self.assertContains(self.client.get(reverse("local_users")), "Preview regeneration")
        response = self.client.post(reverse("preview_local_regeneration"), {"selected_ids": str(identity.pk)})
        job = PskRegeneration.objects.get()
        url = reverse("psk_regeneration_job", args=[job.pk])
        self.assertRedirects(response, url)
        self.assertContains(self.client.get(url), "Cancel preview")
        other_admin = get_user_model().objects.create_superuser("different-admin")
        self.client.force_login(other_admin)
        self.assertEqual(self.client.post(url, {"action": "cancel"}).status_code, 403)
        self.client.force_login(self.admin)
        self.assertRedirects(self.client.post(url, {"action": "cancel"}), url)
        self.client.post(url, {"action": "run", "confirm": "on"})
        self.assertFalse(regeneration.process_one())
        job.refresh_from_db()
        self.assertEqual(job.status, PskRegeneration.Status.CANCELED)
        self.assertEqual(LocalPsk.objects.get(identity=identity).revision, 1)

    def test_scheduled_replacement_email_waits_for_every_managed_profile_and_sends_once(self):
        identity = self.local_key("eligible")
        identity.email = "local@example.test"
        identity.save(update_fields=["email"])
        group = LocalGroup.objects.create(name="Visitors")
        identity.groups.add(group)
        key = LocalPsk.objects.get(identity=identity)
        placements = []
        for name in ("Main", "Other"):
            target = FortiGate.objects.create(name=name, origin="https://gate.example.test", vdom="root", profile=name)
            policy = DeploymentPolicy.objects.create(
                **scope(target), name="Guests", local_group=group, vlan=217,
                group_limit=20, max_profile_groups=10, max_profile_keys=200,
            )
            placements.append(FortiGateKeyPlacement.objects.create(
                **scope(target), local_key=key, policy=policy, group="Visitors", entry="eligible",
                vlan=217, deployed_revision=1,
            ))
        PskDeliverySettings.objects.create(pk=1, enabled=True)
        SmtpSettings.objects.create(pk=1, host="smtp.example.test", sender="wifi@example.test")
        job = self.local_preview(identity)
        url = reverse("psk_regeneration_job", args=[job.pk])
        self.assertContains(self.client.get(url), "Email replacement keys after FortiGate confirms deployment")
        self.assertRedirects(self.client.post(url, {
            "action": "schedule", "confirm": "on", "email_replacements": "on",
            "run_at_iso": (timezone.now() + timedelta(hours=1)).isoformat(),
        }), url)
        self.assertFalse(PskReplacementEmail.objects.exists())
        PskRegeneration.objects.filter(pk=job.pk).update(run_at=timezone.now())
        self.assertTrue(regeneration.process_one())
        intent = PskReplacementEmail.objects.get()
        self.assertEqual(intent.required_placements, [placement.pk for placement in placements])
        self.assertEqual(intent.revision, 2)
        self.assertContains(self.client.get(url), "1 pending")
        with patch("accounts.smtp.send") as send:
            self.assertFalse(delivery.process_one())
            for index, placement in enumerate(placements):
                placement.deployed_revision = 2
                placement.save(update_fields=["deployed_revision"])
                replacement_email.confirm([placement])
                self.assertEqual(delivery.process_one(), index == 1)
            self.assertEqual(send.call_args.args[3], ["local@example.test"])
            key.refresh_from_db()
            self.assertIn(psk.decrypt_local(key), send.call_args.args[2])
            replacement_email.confirm(placements)
            self.assertFalse(delivery.process_one())
            send.assert_called_once()
        self.assertEqual(PskDelivery.objects.get().status, PskDelivery.Status.SENT)
        self.assertContains(self.client.get(url), "1 sent")

    def test_remote_job_requires_ready_source_and_current_approval(self):
        source = DirectoryConnection.objects.create(name="Workspace")
        key = self.remote_key(source, "selected")
        self.client.post(reverse("preview_remote_regeneration"), {"keys": [key.pk]})
        job = PskRegeneration.objects.get()
        self.client.post(reverse("psk_regeneration_job", args=[job.pk]), {"action": "run", "confirm": "on"})
        DirectoryConnection.objects.filter(pk=source.pk).update(psk_generation_settings={"minimum": 16})
        self.assertTrue(regeneration.process_one())
        self.assertEqual(RemotePsk.objects.get(pk=key.pk).revision, 1)
        job.refresh_from_db()
        self.assertEqual(job.status, PskRegeneration.Status.BLOCKED)

    def test_scheduled_remote_job_uses_approved_words_even_if_source_defaults_change(self):
        source = DirectoryConnection.objects.create(name="Workspace")
        key = self.remote_key(source, "selected")
        self.client.post(reverse("preview_remote_regeneration"), {"keys": [key.pk]})
        job = PskRegeneration.objects.get()
        url = reverse("psk_regeneration_job", args=[job.pk])
        data = {
            "action": "schedule", "confirm": "on", "generation_mode": "custom",
            "run_at_iso": (timezone.now() + timedelta(days=1)).isoformat(),
            "replacement-generation_style": "words", "replacement-word_count": 4,
            "replacement-separator": "underscore",
        }
        self.assertContains(
            self.client.post(url, {**data, "replacement-word_count": 9}), "less than or equal to 8",
        )
        job.refresh_from_db()
        self.assertEqual(job.status, PskRegeneration.Status.DRAFT)
        self.assertRedirects(self.client.post(url, data), url)
        self.assertContains(self.client.get(url), "4 common words")
        DirectoryConnection.objects.filter(pk=source.pk).update(psk_generation_settings={"minimum": 16})
        self.assertFalse(regeneration.process_one())
        PskRegeneration.objects.filter(pk=job.pk).update(run_at=timezone.now())
        self.assertTrue(regeneration.process_one())
        key.refresh_from_db()
        self.assertRegex(remote_psk.decrypt(key), r"^[a-z]+(?:_[a-z]+){3}$")
