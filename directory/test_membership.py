from dataclasses import replace

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from .connections import ManagedDirectory
from .models import DirectoryConnection, RemoteUserGroup, SyncRun
from .providers import MockWorkspace
from .sync import latest_success, process_one, queue_sync


class RemoteMembershipTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_user("administrator", is_staff=True, is_superuser=True)

    def setUp(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("directory_sample_new"), {"name": "Sample staff", "enabled": "on"})
        self.connection = DirectoryConnection.objects.get(name="Sample staff")
        self.assertRedirects(response, f"/?source={self.connection.source}")
        self.group = RemoteUserGroup.objects.create(name="Staff", connection=self.connection)
        self.url = reverse("remote_group_edit", args=[self.group.pk])

    def sync(self, provider=None):
        queue_sync(self.admin, self.connection.source)
        self.assertTrue(process_one(provider or ManagedDirectory(self.connection.pk), source=self.connection.source))
        return latest_success(self.connection.source)

    def save_mapping(self, **conditions):
        snapshot = latest_success(self.connection.source)
        return self.client.post(self.url, {"action": "save", "revision": snapshot.pk, **conditions})

    def token(self):
        return self.client.get(self.url).context["preview_token"]

    def apply(self, token):
        return self.client.post(self.url, {"action": "apply", "preview_token": token})

    def test_source_group_and_ou_maps_preview_and_apply_independently(self):
        self.assertContains(self.client.get(self.url), "Sync Sample staff first")
        self.sync()
        self.assertRedirects(self.save_mapping(group="wifi"), self.url + "#membership")
        self.assertFalse(self.group.members.exists())
        editor = self.client.get(self.url)
        self.assertContains(editor, "2 to add")
        self.assertContains(editor, "Save name")
        self.assertContains(editor, "Save mapping")
        self.assertContains(editor, "Apply membership")
        token = self.token()
        self.assertRedirects(self.apply(token), self.url + "#membership")
        self.assertEqual(
            set(self.group.members.values_list("identity__external_id", flat=True)), {"alex", "jordan"}
        )
        self.assertContains(self.apply(token), "membership changed")
        self.assertEqual(self.group.applications.count(), 1)

        self.assertContains(self.save_mapping(group="wifi", org_unit="employees"), "Select one")
        self.assertRedirects(self.save_mapping(org_unit="employees", include_descendants="on"), self.url + "#membership")
        self.assertEqual(self.group.members.count(), 2)
        self.assertContains(self.client.get(self.url), "2 to add · 1 to remove · 1 to keep")
        self.assertRedirects(self.apply(self.token()), self.url + "#membership")
        self.assertEqual(
            set(self.group.members.values_list("identity__external_id", flat=True)), {"alex", "casey", "sam"}
        )

    def test_stale_or_failed_sync_does_not_change_applied_membership(self):
        self.sync()
        self.save_mapping(group="wifi")
        stale = self.token()
        self.sync()
        self.assertContains(self.apply(stale), "membership changed")
        self.assertRedirects(self.apply(self.token()), self.url + "#membership")
        valid_members = list(self.group.members.values_list("identity__external_id", flat=True))
        pending, _ = queue_sync(self.admin, self.connection.source)
        SyncRun.objects.filter(pk=pending.pk).update(status=SyncRun.Status.FAILED)
        self.assertContains(self.client.get(self.url), "Complete a successful sync")
        self.assertIsNone(self.token())
        self.assertContains(self.apply(stale), "Complete a successful sync")
        self.assertEqual(list(self.group.members.values_list("identity__external_id", flat=True)), valid_members)

    def test_removed_source_selector_blocks_apply(self):
        class RemovedWifi(MockWorkspace):
            def fetch_snapshot(self):
                snapshot = super().fetch_snapshot()
                return replace(
                    snapshot,
                    groups=tuple(group for group in snapshot.groups if group.id != "wifi"),
                    memberships=tuple(pair for pair in snapshot.memberships if pair[1] != "wifi"),
                )

        self.sync()
        self.save_mapping(group="wifi")
        self.assertRedirects(self.apply(self.token()), self.url + "#membership")
        self.sync(RemovedWifi())
        self.assertContains(self.client.get(self.url), "rule target is missing")
        self.assertIsNone(self.token())
        self.assertEqual(self.group.members.count(), 2)

    def test_overlapping_groups_can_keep_the_same_stable_identity(self):
        snapshot = self.sync()
        self.save_mapping(group="wifi")
        self.assertRedirects(self.apply(self.token()), self.url + "#membership")

        students = RemoteUserGroup.objects.create(name="Students", connection=self.connection)
        url = reverse("remote_group_edit", args=[students.pk])
        self.assertRedirects(self.client.post(url, {
            "action": "save", "revision": snapshot.pk, "org_unit": "employees",
            "include_descendants": "on",
        }), url + "#membership")
        token = self.client.get(url).context["preview_token"]
        self.assertRedirects(self.client.post(url, {"action": "apply", "preview_token": token}), url + "#membership")
        self.assertTrue(self.group.members.filter(identity__external_id="alex").exists())
        self.assertTrue(students.members.filter(identity__external_id="alex").exists())
        self.assertEqual(self.group.members.count(), 2)
        self.assertEqual(students.members.count(), 3)
