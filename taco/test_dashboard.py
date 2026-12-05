from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from directory.models import DirectoryConnection, RemoteGroupApply, RemoteGroupRule, RemoteUserGroup, SyncRun
from infrastructure.models import FortiGate, FortiGatePreviewRun, FortiGatePreviewSchedule
from infrastructure.ownership import scope


class DashboardTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model()
        cls.admin = users.objects.create_superuser("dashboard-admin")
        cls.operator = users.objects.create_user("dashboard-operator", is_staff=True)
        cls.visitor = users.objects.create_user("dashboard-visitor")
        cls.now = timezone.now()
        cls.workspace = DirectoryConnection.objects.create(
            name="Workspace staff", provider=DirectoryConnection.Provider.GOOGLE,
            sync_interval_minutes=60, next_sync_at=cls.now + timedelta(hours=1),
        )
        cls.good_sync = SyncRun.objects.create(
            source=cls.workspace.source, status=SyncRun.Status.SUCCEEDED, finished_at=cls.now,
        )
        cls.target = FortiGate.objects.create(
            name="Campus FortiGate", origin="https://fortigate.example.test", vdom="root", profile="Campus",
        )
        cls.schedule = FortiGatePreviewSchedule.objects.create(
            **scope(cls.target), interval_minutes=15, next_run_at=cls.now + timedelta(minutes=15),
        )
        cls.url = reverse("dashboard")

    def create_preview(self, *, status=FortiGatePreviewRun.Status.SUCCEEDED, result=None, error="", minutes=0):
        at = self.now + timedelta(minutes=minutes)
        return FortiGatePreviewRun.objects.create(
            schedule=self.schedule, status=status, result=result or {}, error=error, started_at=at, finished_at=at,
        )

    def test_dashboard_routes_respect_roles_and_only_read_stored_status(self):
        self.assertRedirects(self.client.get(self.url), f"{reverse('login')}?next={self.url}")
        self.client.force_login(self.visitor)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.client.force_login(self.operator)
        response = self.client.get(self.url)
        self.assertContains(response, "Workspace staff")
        self.assertNotContains(response, "Campus FortiGate")
        self.assertNotContains(response, "FortiGate previews")
        self.client.force_login(self.admin)
        self.assertEqual(self.client.post(self.url, {}).status_code, 405)
        with patch("infrastructure.profile.read_inventory") as read:
            response = self.client.get(self.url)
        read.assert_not_called()
        self.assertContains(response, "Campus FortiGate")
        self.assertContains(response, "No items need review.")

    def test_dashboard_links_to_held_removals_and_other_review_items_once(self):
        run = self.create_preview(result={
            "counts": {"Remove": 4, "Blocked": 1, "No change": 2}, "held_removals": 4,
            "changes": [{"user": "Fixture user", "entry": "internal-detail-excluded-from-dashboard"}],
        })
        group = RemoteUserGroup.objects.create(connection=self.workspace, name="Pilot group")
        RemoteGroupRule.objects.create(group=group, source_group_id="wifi")
        self.client.force_login(self.admin)
        response = self.client.get(self.url)
        self.assertContains(response, "Last successful sync")
        self.assertContains(response, "Next scheduled sync")
        self.assertContains(response, f"/?source={self.workspace.source}#source-details")
        self.assertContains(response, self.good_sync.finished_at.isoformat())
        self.assertContains(response, self.workspace.next_sync_at.isoformat())
        self.assertContains(response, "Removal batch held")
        self.assertContains(response, "4 keys in the saved plan require batch approval")
        self.assertContains(response, "Blocked 1")
        self.assertContains(response, "Membership review")
        self.assertContains(response, reverse("fortigate_preview_run", args=[self.target.pk, run.pk]))
        self.assertContains(response, reverse("remote_group_edit", args=[group.pk]) + "#membership")
        self.assertEqual(len(response.context["review"]), 2)
        self.assertNotContains(response, "internal-detail-excluded-from-dashboard")
        self.assertNotContains(response, "management_approval")

    def test_failures_keep_last_success_visible_without_reusing_old_changes(self):
        saved = self.create_preview(result={"counts": {"Replace": 2}})
        self.create_preview(status=FortiGatePreviewRun.Status.FAILED, error="FortiGate unavailable.", minutes=1)
        SyncRun.objects.create(
            source=self.workspace.source, status=SyncRun.Status.FAILED, error="Directory unavailable.",
            finished_at=self.now + timedelta(minutes=1),
        )
        self.client.force_login(self.admin)
        response = self.client.get(self.url)
        self.assertContains(response, "Directory sync failed")
        self.assertContains(response, "Directory unavailable.")
        self.assertContains(response, "FortiGate preview failed")
        self.assertContains(response, "FortiGate unavailable.")
        self.assertContains(response, "Last successful preview")
        self.assertContains(response, reverse("fortigate_preview_run", args=[self.target.pk, saved.pk]))
        self.assertNotContains(response, "FortiGate changes to review")
        self.assertEqual(response.context["sources"][0]["last_success"].pk, self.good_sync.pk)

    def test_old_profile_results_and_current_group_mappings_do_not_need_review(self):
        self.create_preview(result={"counts": {"Remove": 4}, "held_removals": 4})
        self.target.profile = "New profile"
        self.target.save(update_fields=["profile"])
        group = RemoteUserGroup.objects.create(connection=self.workspace, name="Applied group")
        rule = RemoteGroupRule.objects.create(group=group, source_group_id="wifi")
        RemoteGroupApply.objects.create(
            group=group, snapshot=self.good_sync, rule_revision=rule.revision, added=1, removed=0, kept=0,
        )
        self.client.force_login(self.admin)
        response = self.client.get(self.url)
        self.assertContains(response, "New profile")
        self.assertNotContains(response, "Removal batch held")
        self.assertNotContains(response, "Membership review")
        self.assertContains(response, "No items need review.")
