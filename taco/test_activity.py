from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from accounts.models import OperatorActivity
from credentials.models import LocalPsk, PskEvent, RemotePsk
from directory.models import DirectoryConnection, LocalIdentity, SyncRun
from directory.providers import MockWorkspace
from directory.sync import save_snapshot
from infrastructure.models import FortiGate, FortiGatePreviewRun, FortiGatePreviewSchedule
from infrastructure.ownership import scope


class ActivityTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model()
        cls.admin = users.objects.create_superuser("audit-admin")
        cls.staff = users.objects.create_user("audit-staff", is_staff=True)
        cls.visitor = users.objects.create_user("visitor")
        cls.source = DirectoryConnection.objects.create(name="Campus Workspace", encrypted_key=b"secret-source")
        cls.target = FortiGate.objects.create(name="Lab Gate", origin="https://lab.example.test", vdom="root", profile="Campus")
        now = timezone.now()
        SyncRun.objects.create(source=cls.source.source, scheduled=True, status=SyncRun.Status.FAILED, finished_at=now - timedelta(minutes=3))
        schedule = FortiGatePreviewSchedule.objects.create(**scope(cls.target))
        cls.preview = FortiGatePreviewRun.objects.create(
            schedule=schedule, status=FortiGatePreviewRun.Status.SUCCEEDED,
            started_at=now - timedelta(minutes=2), finished_at=now - timedelta(minutes=1),
            result={"counts": {}, "changes": [{"key": "secret-preview-field"}]},
        )
        credential = LocalPsk.objects.create(
            identity=LocalIdentity.objects.create(username="demo", display_name="Test identity"), ciphertext=b"secret-passphrase",
        )
        PskEvent.objects.create(credential=credential, operator=cls.admin, action=PskEvent.Action.REVEALED)
        cls.url = reverse("activity")

    def test_joins_history_and_preserves_role_boundaries(self):
        self.assertEqual(self.client.get(self.url).status_code, 302)
        self.client.force_login(self.visitor)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.client.force_login(self.staff)
        self.assertContains(self.client.get(self.url), "Campus Workspace")
        self.assertNotContains(self.client.get(self.url), "Lab Gate")
        self.assertNotContains(self.client.get(self.url), "Wi-Fi key revealed")
        self.client.force_login(self.admin)
        self.assertEqual(self.client.post(self.url, {}).status_code, 405)
        response = self.client.get(self.url)
        self.assertEqual([row["activity_stream"] for row in response.context["page"]], ["local-key", "preview", "directory"])
        self.assertContains(response, "Scheduler")
        self.assertContains(response, reverse("fortigate_preview_run", args=[self.target.pk, self.preview.pk]))
        self.assertNotContains(response, "secret-source")
        self.assertNotContains(response, "secret-passphrase")
        self.assertNotContains(response, "secret-preview-field")

    def test_filters_and_pagination(self):
        self.client.force_login(self.admin)
        response = self.client.get(self.url, {"kind": "directory", "status": "failed", "search": "campus"})
        self.assertEqual(response.context["page"].paginator.count, 1)
        self.assertContains(response, "Campus Workspace")
        self.assertNotContains(response, "Lab Gate")
        OperatorActivity.objects.bulk_create([
            OperatorActivity(operator=self.admin, action="Fixture operation", subject=f"Subject {index}") for index in range(51)
        ])
        response = self.client.get(self.url, {"kind": "manual", "search": "Fixture operation", "page": 2})
        self.assertEqual(response.context["page"].paginator.count, 51)
        self.assertEqual(len(response.context["page"]), 1)

    def test_edit_is_logged_with_actor_and_target(self):
        self.client.force_login(self.staff)
        user = LocalIdentity.objects.get(username="demo")
        response = self.client.post(reverse("local_user_edit", args=[user.pk]), {
            "username": user.username, "display_name": "Renamed identity", "enabled": "on",
        })
        self.assertRedirects(response, reverse("local_users"))
        event = OperatorActivity.objects.get()
        self.assertEqual((event.operator, event.action, event.subject), (self.staff, "Local user saved", "Renamed identity"))
        self.assertContains(self.client.get(self.url), "Renamed identity")

    def test_remote_key_activity_resolves_and_searches_the_source_identity(self):
        run = SyncRun.objects.create(source=self.source.source, status=SyncRun.Status.SUCCEEDED)
        save_snapshot(run, MockWorkspace().fetch_snapshot())
        RemotePsk.objects.create(connection=self.source, external_id="alex", issued_by=self.admin, ciphertext=b"test-secret")
        self.client.force_login(self.admin)
        response = self.client.get(self.url, {"kind": "manual", "search": "Alex Rivera"})
        self.assertEqual(response.context["page"].paginator.count, 1)
        self.assertContains(response, "Remote Wi-Fi key issued")
        self.assertContains(response, "Campus Workspace")
        self.assertNotContains(response, "test-secret")
