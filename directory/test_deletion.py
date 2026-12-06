from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse

from accounts.models import OperatorActivity
from credentials.models import LocalPsk, PskEvent, RemotePsk, RemotePskReveal
from infrastructure.models import DeploymentPolicy, FortiGate, FortiGateKeyPlacement

from .models import DirectoryConnection, LocalGroup, LocalIdentity, RemoteGroupApply, RemoteGroupMember, RemoteUserGroup, SyncRun
from .providers import MockWorkspace
from .sync import save_snapshot


class DirectoryDeletionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_superuser("admin")
        cls.operator = get_user_model().objects.create_user("operator", is_staff=True)
        cls.local = LocalIdentity.objects.create(username="local", display_name="Local User")
        cls.local_key = LocalPsk.objects.create(identity=cls.local, ciphertext=b"dummy")
        cls.source = DirectoryConnection.objects.create(name="Sample", provider="mock", encrypted_key=b"")
        cls.target = FortiGate.objects.create(name="Lab", origin="https://lab.example.test", vdom="root", profile="profile")

    def setUp(self):
        self.client.force_login(self.admin)
        self.local_url = reverse("local_user_delete", args=[self.local.pk])
        self.source_url = reverse("directory_connection_delete", args=[self.source.pk])

    def test_confirmation_is_read_only_and_deletes_local_user_and_key(self):
        group = LocalGroup.objects.create(name="Guest")
        self.local.groups.add(group)
        PskEvent.objects.create(credential=self.local_key, action=PskEvent.Action.GENERATED)
        self.assertContains(self.client.get(reverse("local_user_edit", args=[self.local.pk])), self.local_url)
        self.assertContains(self.client.get(self.local_url), "Delete local user")
        self.assertTrue(LocalIdentity.objects.filter(pk=self.local.pk).exists())
        self.assertRedirects(self.client.post(self.local_url), reverse("local_users"))
        self.assertFalse(LocalIdentity.objects.filter(pk=self.local.pk).exists())
        self.assertFalse(LocalPsk.objects.filter(pk=self.local_key.pk).exists())
        self.assertTrue(LocalGroup.objects.filter(pk=group.pk).exists())
        self.assertTrue(OperatorActivity.objects.filter(operator=self.admin, action="Local user deleted").exists())

    def test_managed_local_key_blocks_deletion(self):
        placement = FortiGateKeyPlacement.objects.create(
            target=self.target, origin=self.target.origin, vdom="root", profile="profile", group="Guest", entry="local",
            local_key=self.local_key, vlan=10,
        )
        self.assertContains(self.client.post(self.local_url), "still tracks", status_code=409)
        self.assertTrue(LocalIdentity.objects.filter(pk=self.local.pk).exists())
        self.assertTrue(FortiGateKeyPlacement.objects.filter(pk=placement.pk).exists())

    def test_source_deletion_removes_only_its_data(self):
        run = SyncRun.objects.create(source=self.source.source, status=SyncRun.Status.SUCCEEDED)
        queued = SyncRun.objects.create(source=self.source.source)
        other = SyncRun.objects.create(source="mock", status=SyncRun.Status.SUCCEEDED)
        for snapshot_run in [run, other]:
            save_snapshot(snapshot_run, MockWorkspace().fetch_snapshot())
        identity = run.identities.first()
        group = RemoteUserGroup.objects.create(connection=self.source, name="Mapped users")
        RemoteGroupMember.objects.create(group=group, identity=identity)
        RemoteGroupApply.objects.create(group=group, snapshot=run, rule_revision=1, added=1, kept=0, removed=0)
        key = RemotePsk.objects.create(connection=self.source, external_id=identity.external_id, ciphertext=b"dummy")
        RemotePskReveal.objects.create(credential=key, operator=self.admin)

        self.assertContains(self.client.get(reverse("directory_connection_edit", args=[self.source.pk])), self.source_url)
        self.assertContains(self.client.get(self.source_url), "Delete remote user source")
        self.assertTrue(DirectoryConnection.objects.filter(pk=self.source.pk).exists())
        self.assertRedirects(self.client.post(self.source_url), reverse("directory"))
        self.assertFalse(DirectoryConnection.objects.filter(pk=self.source.pk).exists())
        self.assertFalse(SyncRun.objects.filter(pk__in=[run.pk, queued.pk]).exists())
        self.assertFalse(RemotePsk.objects.filter(pk=key.pk).exists())
        self.assertTrue(other.identities.exists())
        self.assertTrue(OperatorActivity.objects.filter(operator=self.admin, action="Remote user source deleted").exists())

    def test_source_dependencies_are_enforced_on_post(self):
        group = RemoteUserGroup.objects.create(connection=self.source, name="Mapped users")
        DeploymentPolicy.objects.create(
            name="Guest policy", target=self.target, remote_group=group, vlan=10,
            group_limit=10, max_profile_groups=10, max_profile_keys=100,
        )
        SyncRun.objects.create(source=self.source.source, status=SyncRun.Status.RUNNING)
        response = self.client.post(self.source_url)
        self.assertContains(response, "A FortiGate deployment policy", status_code=409)
        self.assertContains(response, "A directory sync is running", status_code=409)
        self.assertTrue(DirectoryConnection.objects.filter(pk=self.source.pk).exists())
        self.assertTrue(RemoteUserGroup.objects.filter(pk=group.pk).exists())

    def test_administrator_and_csrf_are_required(self):
        for url in [self.local_url, self.source_url]:
            self.client.force_login(self.operator)
            self.assertEqual(self.client.get(url).status_code, 403)
            self.assertEqual(self.client.post(url).status_code, 403)
            csrf_client = Client(enforce_csrf_checks=True)
            csrf_client.force_login(self.admin)
            self.assertEqual(csrf_client.post(url).status_code, 403)
