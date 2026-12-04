from dataclasses import replace
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

from .models import SyncRun
from .providers import MockWorkspace
from .sync import claim_sync, finish_sync, latest_success, process_one, queue_sync


class BrokenWorkspace(MockWorkspace):
    def fetch_snapshot(self):
        snapshot = super().fetch_snapshot()
        return replace(snapshot, memberships=(("missing-user", "wifi"),))


class PilotWorkflowTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model().objects
        cls.operator = users.create_user("operator", is_staff=True)
        cls.other_user = users.create_user("directory-user")

    def setUp(self):
        self.client.force_login(self.operator)

    def import_directory(self):
        self.client.post(reverse("sync"))
        self.assertTrue(process_one(MockWorkspace()))
        return latest_success()

    def preview(self, snapshot, **rule):
        values = {"revision": snapshot.pk, "match_mode": "all", **rule}
        return self.client.post(reverse("preview"), values)

    def test_manual_sync_and_preview(self):
        source_url = f"{reverse('directory')}?source=builtin"
        response = self.client.get(source_url)
        self.assertContains(response, "Waiting for a directory snapshot")

        snapshot = self.import_directory()
        response = self.client.get(source_url)
        self.assertContains(response, "Last successful sync")
        self.assertEqual(snapshot.identities.count(), 5)

        response = self.preview(
            snapshot, group="wifi", org_unit="employees", include_descendants="on"
        )
        self.assertContains(response, "1 of 5 eligible")
        self.assertContains(response, "Direct group membership + OU scope")
        self.assertContains(response, "Workspace account suspended")
        self.assertEqual(
            [row.identity.external_id for row in response.context["results"] if row.eligible],
            ["alex"],
        )

    def test_exact_ou_group_only_and_any(self):
        snapshot = self.import_directory()
        cases = [
            ({"org_unit": "employees"}, {"casey", "sam"}),
            ({"group": "wifi"}, {"alex", "jordan"}),
            (
                {"group": "wifi", "org_unit": "employees", "match_mode": "any"},
                {"alex", "casey", "jordan", "sam"},
            ),
        ]
        for rule, expected in cases:
            with self.subTest(rule=rule):
                response = self.preview(snapshot, **rule)
                actual = {row.identity.external_id for row in response.context["results"] if row.eligible}
                self.assertEqual(actual, expected)

    def test_partial_import_rolls_back_and_preserves_previous_snapshot(self):
        original = self.import_directory()
        failed, _ = queue_sync(self.operator)
        with self.assertLogs("directory.sync", level="ERROR") as logs:
            self.assertTrue(process_one(BrokenWorkspace()))
        self.assertNotIn("missing-user", str(logs.output))
        failed.refresh_from_db()
        self.assertEqual(failed.status, SyncRun.Status.FAILED)
        self.assertFalse(failed.identities.exists())
        self.assertFalse(failed.org_units.exists())
        self.assertFalse(failed.groups.exists())
        self.assertEqual(latest_success(), original)
        self.assertContains(self.preview(original, group="wifi"), "2 of 5 eligible")

    def test_duplicate_requests_share_one_queued_run(self):
        self.client.post(reverse("sync"))
        self.client.post(reverse("sync"))
        self.assertEqual(SyncRun.objects.count(), 1)
        self.assertTrue(process_one(MockWorkspace()))
        self.assertFalse(process_one(MockWorkspace()))

    def test_empty_rule_and_stale_snapshot_are_rejected(self):
        first = self.import_directory()
        self.assertContains(self.preview(first), "Select a group")
        self.import_directory()
        self.assertContains(self.preview(first, group="wifi"), "The directory has changed")

    def test_operator_access_csrf_and_custom_admin_exclusion(self):
        self.assertNotIn("django.contrib.admin", settings.INSTALLED_APPS)
        self.assertContains(self.client.get("/admin/"), "Page not found", status_code=404)
        self.assertRedirects(Client().get(reverse("directory")), "/sign-in/?next=/")
        self.assertContains(Client().get(reverse("login")), "Use your TACO operator account")
        self.assertEqual(self.client.get(reverse("sync")).status_code, 405)
        self.assertEqual(self.client.get(reverse("logout")).status_code, 405)
        guarded = Client(enforce_csrf_checks=True)
        guarded.force_login(self.operator)
        self.assertContains(guarded.post(reverse("sync")), "Access denied", status_code=403)
        self.client.force_login(self.other_user)
        for path in ("directory", "preview"):
            self.assertEqual(self.client.get(reverse(path)).status_code, 403)
        self.assertEqual(self.client.post(reverse("sync")).status_code, 403)
        self.assertFalse(SyncRun.objects.exists())

    def test_custom_sign_in_and_sign_out(self):
        self.operator.set_password("test-only passphrase")
        self.operator.save(update_fields=["password"])
        browser = Client()
        response = browser.post(reverse("login"), {
            "username": self.operator.username,
            "password": "test-only passphrase",
        })
        self.assertRedirects(response, reverse("directory"))
        self.assertRedirects(browser.post(reverse("logout")), reverse("login"))
        self.assertEqual(browser.get(reverse("directory")).status_code, 302)

    def test_stylesheet_is_served(self):
        response = self.client.get("/static/taco.css")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b".topbar", b"".join(response.streaming_content))


class SyncLeaseTests(TestCase):
    def test_each_source_uses_its_own_queue_and_snapshot(self):
        with self.settings(DIRECTORY_SOURCE="google:CStaff"):
            staff, _ = queue_sync(None)
        with self.settings(DIRECTORY_SOURCE="entra:students"):
            self.assertIsNone(claim_sync())
            students, _ = queue_sync(None)
            self.assertTrue(process_one(MockWorkspace()))
            self.assertEqual(latest_success(), students)
        with self.settings(DIRECTORY_SOURCE="google:CStaff"):
            self.assertIsNone(latest_success())
            self.assertTrue(process_one(MockWorkspace()))
            self.assertEqual(latest_success(), staff)

    def test_reclaimed_sync_rejects_result_from_old_worker(self):
        run, _ = queue_sync(None)
        old_claim = claim_sync()
        _, created = queue_sync(None)
        self.assertFalse(created)
        self.assertIsNone(claim_sync())
        SyncRun.objects.filter(pk=run.pk).update(leased_until=timezone.now() - timedelta(seconds=1))
        new_claim = claim_sync()
        self.assertNotEqual(old_claim.claim_id, new_claim.claim_id)
        finish_sync(old_claim, error="Stale worker")
        run.refresh_from_db()
        self.assertEqual(run.status, SyncRun.Status.RUNNING)
        finish_sync(new_claim, snapshot=MockWorkspace().fetch_snapshot())
        self.assertEqual(latest_success(), run)
