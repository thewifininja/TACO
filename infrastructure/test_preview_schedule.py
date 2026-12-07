from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from accounts.models import SmtpSettings
from credentials.models import LocalPsk, RemotePsk
from directory.models import DirectoryConnection, LocalGroup, LocalIdentity, RemoteGroupApply, RemoteGroupRule, RemoteUserGroup
from directory.providers import MockWorkspace
from directory.sync import latest_success, process_one as sync_directory, queue_sync

from . import preview_schedule, removal_alerts
from .fortigate import DiscoveryError
from .models import DeploymentPolicy, FortiGate, FortiGateKeyPlacement, FortiGatePreviewRun, FortiGatePreviewSchedule
from .ownership import scope


class PreviewScheduleTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model()
        cls.admin = users.objects.create_superuser("admin")
        cls.operator = users.objects.create_user("operator", is_staff=True)
        cls.inventory = {"profiles": [{"name": "Campus", "groups": []}]}
        cls.target = FortiGate.objects.create(
            name="Campus FortiGate", origin="https://fortigate.example.test", vdom="root",
            profile="Campus", inventory=cls.inventory,
        )

    def configure(self, interval):
        self.client.force_login(self.admin)
        url = reverse("fortigate_preview_schedule", args=[self.target.pk])
        form = self.client.get(url).context["form"]
        return self.client.post(url, {"profile_scope": form.initial["profile_scope"], "interval_minutes": interval})

    def due(self, at=None):
        FortiGatePreviewSchedule.objects.filter(target=self.target).update(next_run_at=at or timezone.now())

    def test_schedule_is_opt_in_scope_bound_and_admin_only(self):
        url = reverse("fortigate_preview_schedule", args=[self.target.pk])
        self.client.force_login(self.operator)
        self.assertEqual(self.client.get(url).status_code, 403)
        self.assertEqual(self.client.post(url, {"interval_minutes": 60}).status_code, 403)
        self.assertFalse(preview_schedule.process_one())
        self.assertRedirects(self.configure(60), url)
        schedule = FortiGatePreviewSchedule.objects.get()
        self.assertEqual(schedule.interval_minutes, 60)
        self.assertGreater(schedule.next_run_at, timezone.now())
        self.assertFalse(preview_schedule.process_one())
        token = self.client.get(url).context["form"].initial["profile_scope"]
        self.target.profile = "Other"
        self.target.save(update_fields=["profile"])
        self.due()
        self.assertFalse(preview_schedule.process_one())
        self.assertContains(self.client.post(url, {
            "profile_scope": token, "interval_minutes": 15,
        }), "The selected profile changed")
        self.target.profile = "Campus"
        self.target.save(update_fields=["profile"])
        self.assertRedirects(self.configure(""), url)
        schedule.refresh_from_db()
        self.assertIsNone(schedule.interval_minutes)
        self.assertIsNone(schedule.next_run_at)
        self.assertFalse(preview_schedule.process_one())

    def test_worker_saves_proposals_without_approvals_and_preserves_last_success_on_failure(self):
        group = LocalGroup.objects.create(name="Staff")
        user = LocalIdentity.objects.create(username="sample", display_name="Sample User")
        group.identities.add(user)
        LocalPsk.objects.create(identity=user, ciphertext=b"encrypted-fixture", key_fingerprint="fixture")
        DeploymentPolicy.objects.create(
            **scope(self.target), local_group=group, name="Staff Wi-Fi", vlan=210, group_limit=10,
            max_profile_groups=3, max_profile_keys=30, prefix="Staff", allow_create=True,
        )
        self.configure(15)
        self.due()
        with (
            patch("infrastructure.preview_schedule.read_inventory", return_value=self.inventory) as read,
            patch("infrastructure.remote_apply.approval_data") as approval,
            patch("infrastructure.removal_guard.approval") as removal_approval,
        ):
            self.assertTrue(preview_schedule.process_one())
            self.assertFalse(preview_schedule.process_one())
            read.assert_called_once_with(self.target, include_key_names=True)
            approval.assert_not_called()
            removal_approval.assert_not_called()

        run = FortiGatePreviewRun.objects.get()
        self.assertEqual(run.status, FortiGatePreviewRun.Status.SUCCEEDED)
        self.assertEqual(run.result["counts"], {"Add": 1})
        self.assertEqual(run.result["changes"][0]["group"], "Staff-001")
        history_url = reverse("fortigate_preview_schedule", args=[self.target.pk])
        run_url = reverse("fortigate_preview_run", args=[self.target.pk, run.pk])
        self.assertContains(self.client.get(history_url), run_url)
        response = self.client.get(run_url)
        self.assertContains(response, "Sample User")
        self.assertNotContains(response, "encrypted-fixture")
        self.assertNotContains(response, "management_approval")
        self.assertEqual(self.client.post(run_url, {}).status_code, 405)

        self.due()
        with patch("infrastructure.preview_schedule.read_inventory", side_effect=DiscoveryError("FortiGate unavailable.")):
            self.assertTrue(preview_schedule.process_one())
        failure = FortiGatePreviewRun.objects.first()
        self.assertEqual(failure.status, FortiGatePreviewRun.Status.FAILED)
        self.assertEqual(failure.result, {})
        self.assertContains(self.client.get(history_url), "FortiGate unavailable.")
        self.assertContains(self.client.get(run_url), "Sample User")

    def test_active_claim_prevents_overlap_and_expired_worker_cannot_publish(self):
        self.configure(15)
        self.due()
        now = timezone.now()
        original = preview_schedule.claim_due(now)
        self.assertIsNotNone(original)
        self.due(now)
        self.assertIsNone(preview_schedule.claim_due(now))
        new_run = preview_schedule.claim_due(now + preview_schedule.RUN_TIMEOUT)
        self.assertIsNotNone(new_run)
        preview_schedule.finish(original, result={"changes": []})
        original.refresh_from_db()
        self.assertEqual(original.status, FortiGatePreviewRun.Status.FAILED)
        self.assertEqual(original.result, {})

    def test_saved_preview_reports_a_removal_hold_without_signing(self):
        SmtpSettings.objects.create(
            pk=1, enabled=True, host="smtp.example.test", sender="taco@example.test",
            recipients=["admin@example.test"], base_url="https://taco.example.test",
        )
        connection = DirectoryConnection.objects.create(name="Dummy source", provider=DirectoryConnection.Provider.MOCK)
        queue_sync(self.admin, connection.source)
        self.assertTrue(sync_directory(MockWorkspace(), source=connection.source))
        group = RemoteUserGroup.objects.create(name="Remote group", connection=connection)
        rule = RemoteGroupRule.objects.create(group=group, source_group_id="wifi")
        RemoteGroupApply.objects.create(
            group=group, snapshot=latest_success(connection.source), rule_revision=rule.revision,
            operator=self.admin, added=0, removed=1, kept=0,
        )
        policy = DeploymentPolicy.objects.create(
            **scope(self.target), remote_group=group, name="Remote Wi-Fi", vlan=210, group_limit=10,
            max_profile_groups=3, max_profile_keys=30,
        )
        key = RemotePsk.objects.create(connection=connection, external_id="alex", key_fingerprint="fixture")
        FortiGateKeyPlacement.objects.create(
            **scope(self.target), policy=policy, remote_key=key, group="Remote", entry="dummy-entry", vlan=210,
        )
        inventory = {"profiles": [{"name": "Campus", "groups": [
            {"name": "Remote", "vlan": 210, "key_count": 1, "key_names": ["dummy-entry"]},
        ]}]}
        self.configure(15)
        self.due()
        with (
            patch("infrastructure.preview_schedule.read_inventory", return_value=inventory),
            patch("infrastructure.remote_removal.sign_proposal") as sign_proposal,
        ):
            self.assertTrue(preview_schedule.process_one())
            sign_proposal.assert_not_called()
        run = FortiGatePreviewRun.objects.get()
        self.assertEqual(run.result["counts"], {"Remove": 1})
        self.assertEqual(run.result["held_removals"], 1)
        self.assertEqual(FortiGateKeyPlacement.objects.count(), 1)
        self.assertEqual(run.schedule.auto_held_placements, [FortiGateKeyPlacement.objects.get().pk])
        with patch("accounts.smtp.send") as send:
            self.assertTrue(removal_alerts.process_one())
            body = send.call_args.args[2]
            self.assertIn("https://taco.example.test" + reverse("fortigate_preview_run", args=[self.target.pk, run.pk]), body)
            self.assertIn("https://taco.example.test" + reverse("fortigate_sync_preview", args=[self.target.pk]), body)
            self.assertNotIn("dummy-entry", body)
            self.assertFalse(removal_alerts.process_one())
            send.assert_called_once()
        self.assertEqual(FortiGateKeyPlacement.objects.count(), 1)
