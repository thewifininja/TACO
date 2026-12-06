from dataclasses import replace
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from infrastructure.models import DeploymentPolicy, FortiGate, FortiGatePreviewRun, FortiGatePreviewSchedule
from infrastructure.ownership import scope
from infrastructure.preview_schedule import claim_due, finish, process_one as run_preview

from .membership import apply_preview, preview_token, revision_payload
from .models import DirectoryConnection, LocalGroup, LocalIdentity, RemoteGroupRule, RemoteUserGroup, SyncRun
from .providers import DirectoryImportError, MockWorkspace
from .sync import latest_success, process_one, queue_sync
from .sync_schedule import queue_due


class SnapshotProvider:
    def __init__(self, snapshot):
        self.snapshot = snapshot

    def fetch_snapshot(self):
        return self.snapshot


class DirectorySchedulingTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_superuser("operator")
        cls.staff = get_user_model().objects.create_user("staff", is_staff=True)
        cls.source = DirectoryConnection.objects.create(name="Sample source", provider=DirectoryConnection.Provider.MOCK)

    def setUp(self):
        self.schedule_url = reverse("directory_sync_schedule", args=[self.source.pk])
        self.client.force_login(self.admin)

    def due(self, *, enabled=True):
        DirectoryConnection.objects.filter(pk=self.source.pk).update(enabled=enabled, next_sync_at=timezone.now())

    def test_admin_schedule_queues_once_alongside_manual_sync_and_respects_pause(self):
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get(self.schedule_url).status_code, 403)
        self.assertEqual(self.client.post(self.schedule_url, {"interval_minutes": 15}).status_code, 403)
        self.client.force_login(self.admin)
        self.assertFalse(queue_due())
        self.assertRedirects(
            self.client.post(self.schedule_url, {"interval_minutes": 15}),
            f"/?source={self.source.source}#source-details",
        )
        self.assertFalse(queue_due())
        self.due(enabled=False)
        self.assertFalse(queue_due())
        self.due()
        self.assertTrue(queue_due())
        self.assertFalse(queue_due())
        self.assertEqual(SyncRun.objects.get().status, SyncRun.Status.QUEUED)
        self.assertTrue(SyncRun.objects.get().scheduled)
        self.due()
        self.assertFalse(queue_due())
        self.assertEqual(SyncRun.objects.count(), 1)
        self.assertTrue(process_one(MockWorkspace(), source=self.source.source))
        self.assertIsNotNone(latest_success(self.source.source))
        self.assertContains(self.client.get(f"/?source={self.source.source}"), "Scheduled")
        self.client.post(self.schedule_url, {"interval_minutes": ""})
        self.due()
        self.assertFalse(queue_due())

    def policy(self, name, *, remote_group=None, local_group=None):
        inventory = {"profiles": [{"name": "Wi-Fi", "groups": []}]}
        target = FortiGate.objects.create(
            name=name, origin="https://gate.example.test", vdom="root", profile="Wi-Fi", inventory=inventory,
        )
        DeploymentPolicy.objects.create(
            **scope(target), name=name, remote_group=remote_group, local_group=local_group, vlan=210,
            group_limit=10, max_profile_groups=2, max_profile_keys=20, allow_create=True, prefix="Campus",
        )
        return target

    def sync(self, provider):
        queue_sync(self.admin, self.source.source)
        self.assertTrue(process_one(provider, source=self.source.source))
        return latest_success(self.source.source)

    def apply(self, group, rule, snapshot):
        return apply_preview(group, self.admin, preview_token(revision_payload(group, rule, snapshot)))

    def test_snapshot_changes_are_scoped_and_mapping_stays_manual(self):
        wifi = RemoteUserGroup.objects.create(name="Wi-Fi", connection=self.source)
        engineering = RemoteUserGroup.objects.create(name="Engineering", connection=self.source)
        wifi_rule = RemoteGroupRule.objects.create(group=wifi, source_group_id="wifi")
        engineering_rule = RemoteGroupRule.objects.create(group=engineering, source_group_id="engineering")
        wifi_target = self.policy("Guest FortiGate", remote_group=wifi)
        self.policy("Engineering FortiGate", remote_group=engineering)
        raw = MockWorkspace().fetch_snapshot()
        first = self.sync(SnapshotProvider(raw))
        self.apply(wifi, wifi_rule, first)
        self.apply(engineering, engineering_rule, first)
        schedules = FortiGatePreviewSchedule.objects.all()
        self.assertEqual(schedules.filter(change_pending_at__isnull=False).count(), 2)
        schedules.update(change_pending_at=None)
        # Legacy installations did not save a digest for the already-applied snapshot.
        SyncRun.objects.filter(pk=first.pk).update(content_digest="")

        unchanged = self.sync(SnapshotProvider(replace(raw, memberships=tuple(reversed(raw.memberships)))))
        self.assertEqual(unchanged.content_digest, first.content_digest)
        self.assertFalse(schedules.filter(change_pending_at__isnull=False).exists())
        editor = self.client.get(reverse("remote_group_edit", args=[wifi.pk]))
        self.assertIsNone(editor.context["preview_token"])

        changed = self.sync(SnapshotProvider(replace(
            raw, memberships=tuple(pair for pair in raw.memberships if pair != ("jordan", "wifi")),
        )))
        self.assertNotEqual(changed.content_digest, first.content_digest)
        self.assertEqual(
            list(schedules.filter(change_pending_at__isnull=False).values_list("target_id", flat=True)),
            [wifi_target.pk],
        )
        self.assertTrue(wifi.members.filter(identity__external_id="jordan").exists())
        with patch("infrastructure.preview_schedule.read_inventory", return_value=wifi_target.inventory):
            self.assertTrue(run_preview())
            self.assertFalse(run_preview())
        self.assertEqual(FortiGatePreviewRun.objects.get().trigger, FortiGatePreviewRun.Trigger.CHANGE)
        self.assertIsNone(schedules.get(target=wifi_target).next_run_at)

        self.apply(wifi, wifi_rule, changed)
        self.assertFalse(wifi.members.filter(identity__external_id="jordan").exists())
        self.assertIsNotNone(schedules.get(target=wifi_target).change_pending_at)
        schedules.update(change_pending_at=None)
        with patch.object(SnapshotProvider, "fetch_snapshot", side_effect=DirectoryImportError("Fixture failure.")):
            self.assertEqual(self.sync(SnapshotProvider(raw)), changed)
        self.assertEqual(SyncRun.objects.order_by("-pk").first().status, SyncRun.Status.FAILED)
        self.assertFalse(schedules.filter(change_pending_at__isnull=False).exists())

    def test_local_edit_coalesces_with_drift_and_only_updates_its_profile(self):
        group = LocalGroup.objects.create(name="Local staff")
        member = LocalIdentity.objects.create(username="member", display_name="Member")
        group.identities.add(member)
        target = self.policy("Local FortiGate", local_group=group)
        self.policy("Other FortiGate", local_group=LocalGroup.objects.create(name="Other"))
        url = reverse("local_user_edit", args=[member.pk])
        self.client.post(url, {"username": member.username, "display_name": "Updated member", "groups": [group.pk]})
        schedule = FortiGatePreviewSchedule.objects.get()
        self.assertEqual(schedule.target, target)
        self.assertIsNotNone(schedule.change_pending_at)
        schedule.interval_minutes = 60
        schedule.next_run_at = timezone.now() - timedelta(minutes=2)
        schedule.save()
        with patch("infrastructure.preview_schedule.read_inventory", return_value=target.inventory) as read:
            self.assertTrue(run_preview())
            self.assertFalse(run_preview())
            read.assert_called_once()
        self.assertEqual(FortiGatePreviewRun.objects.get().trigger, FortiGatePreviewRun.Trigger.BOTH)
        schedule.refresh_from_db()
        self.assertIsNone(schedule.change_pending_at)
        self.assertGreater(schedule.next_run_at, timezone.now())

        self.client.post(url, {"username": member.username, "display_name": "While running", "groups": [group.pk]})
        claimed = claim_due(timezone.now())
        self.assertIsNotNone(claimed)
        self.client.post(url, {"username": member.username, "display_name": "After claim", "groups": [group.pk]})
        self.assertIsNone(claim_due(timezone.now()))
        finish(claimed, result={"counts": {}, "changes": [], "held_removals": 0})
        with patch("infrastructure.preview_schedule.read_inventory", return_value=target.inventory):
            self.assertTrue(run_preview())
        newest = FortiGatePreviewRun.objects.first()
        self.assertEqual(newest.trigger, FortiGatePreviewRun.Trigger.CHANGE)
        self.assertEqual(newest.result["changes"][0]["user"], "After claim")
