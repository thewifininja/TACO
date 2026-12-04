from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from credentials.models import LocalPsk
from directory.models import DirectoryConnection, LocalGroup, LocalIdentity, RemoteGroupMember, RemoteUserGroup, SyncRun
from directory.providers import MockWorkspace
from directory.sync import latest_success, process_one, queue_sync

from .models import DeploymentPolicy, FortiGate


class SyncPreviewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_user("admin", is_staff=True, is_superuser=True)
        cls.target = FortiGate.objects.create(
            name="Campus", origin="https://gate.example.test", vdom="root", profile="Campus",
            inventory={"profiles": [{"name": "Campus", "groups": []}]},
        )

    def setUp(self):
        self.client.force_login(self.admin)
        self.url = reverse("fortigate_sync_preview", args=[self.target.pk])

    def policy(self, name, *, priority, vlan, **group):
        return DeploymentPolicy.objects.create(
            target=self.target, origin=self.target.origin, vdom=self.target.vdom,
            profile=self.target.profile, name=name, priority=priority, vlan=vlan,
            group_limit=100, max_profile_groups=10, max_profile_keys=300, **group,
        )

    def test_local_overlap_yields_one_winner_and_surfaces_ties(self):
        staff = LocalGroup.objects.create(name="Staff")
        students = LocalGroup.objects.create(name="Students")
        identity = LocalIdentity.objects.create(username="alex", display_name="Alex")
        identity.groups.set([staff, students])
        LocalPsk.objects.create(identity=identity, ciphertext=b"demo-encrypted-value", key_fingerprint="demo")
        staff_policy = self.policy("Staff access", priority=10, vlan=911, local_group=staff)
        students_policy = self.policy("Student access", priority=20, vlan=912, local_group=students)

        response = self.client.get(self.url)
        rows = list(response.context["page"])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].winner, staff_policy)
        self.assertEqual(rows[0].matches, [staff_policy, students_policy])
        self.assertContains(response, "Local PSK available")
        self.assertNotContains(response, "demo-encrypted-value")

        students_policy.priority = 10
        students_policy.save(update_fields=["priority"])
        response = self.client.get(self.url)
        row, = response.context["page"]
        self.assertIsNone(row.winner)
        self.assertEqual(row.status, "Priority conflict")

    def test_same_remote_id_across_connections_stays_distinct(self):
        for index in (1, 2):
            connection = DirectoryConnection.objects.create(
                name=f"Source {index}", provider=DirectoryConnection.Provider.MOCK,
            )
            queue_sync(self.admin, connection.source)
            process_one(MockWorkspace(), source=connection.source)
            identity = latest_success(connection.source).identities.get(external_id="alex")
            for label, priority in (("Staff", 10), ("Students", 20)):
                group = RemoteUserGroup.objects.create(name=label, connection=connection)
                RemoteGroupMember.objects.create(group=group, identity=identity)
                self.policy(f"{label} {index}", priority=priority, vlan=911, remote_group=group)
            if index == 2:
                run, _ = queue_sync(self.admin, connection.source)
                SyncRun.objects.filter(pk=run.pk).update(status=SyncRun.Status.FAILED)

        response = self.client.get(self.url)
        rows = list(response.context["page"])
        self.assertEqual([row.person.source for row in rows], ["Source 1", "Source 2"])
        self.assertEqual([len(row.matches) for row in rows], [2, 2])
        self.assertEqual([row.status for row in rows], [
            "Remote PSK issuance pending", "Source needs a successful sync",
        ])
        self.assertEqual([row.winner.name for row in rows], ["Staff 1", "Staff 2"])
        self.assertFalse(LocalPsk.objects.exists())
