from contextlib import nullcontext
from hashlib import sha256
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse

from accounts.models import OperatorActivity
from credentials import remote_psk
from credentials.models import LocalPsk, PskDelivery, PskEvent, RemotePsk, RemotePskReveal
from infrastructure import retirement
from infrastructure.fortigate import DiscoveryError
from infrastructure.models import DeploymentPolicy, FortiGate, FortiGateKeyPlacement, FortiGateKeyRemoval, FortiGateKeyRetirement

from .membership import reconcile_source_memberships
from .models import (
    DirectoryConnection, LocalGroup, LocalIdentity, RemoteGroupApply, RemoteGroupMember, RemoteGroupRule,
    RemoteUserExclusion, RemoteUserGroup, SyncRun,
)
from .providers import MockWorkspace
from .sync import save_snapshot


class DirectoryDeletionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_superuser("admin")
        cls.operator = get_user_model().objects.create_user("operator", is_staff=True)
        cls.local = LocalIdentity.objects.create(username="local", display_name="Local User")
        cls.local_key = LocalPsk.objects.create(identity=cls.local, ciphertext=b"dummy", key_fingerprint=sha256(bytes(32)).hexdigest())
        cls.source = DirectoryConnection.objects.create(name="Sample", provider="mock", encrypted_key=b"")
        cls.target = FortiGate.objects.create(name="Lab", origin="https://lab.example.test", vdom="root", profile="profile")

    def setUp(self):
        self.client.force_login(self.admin)
        self.local_url = reverse("local_user_delete", args=[self.local.pk])
        self.source_url = reverse("directory_connection_delete", args=[self.source.pk])

    def approve(self, url):
        return self.client.post(url, {"approval": self.client.get(url).context["approval"]})

    def placement(self, *, entry="local", group="Guest", **kwargs):
        return FortiGateKeyPlacement.objects.create(
            target=self.target, origin=self.target.origin, vdom="root", profile="profile", group=group,
            entry=entry, vlan=10, **kwargs,
        )

    def inventory(self, names, *, vlan=10, revisions=None):
        group = {"name": "Guest", "vlan": vlan, "key_names": names, "key_count": len(names)}
        if revisions:
            group["key_revisions"] = revisions
        return {"profiles": [{"name": "profile", "groups": [group]}]}

    def test_confirmation_is_read_only_and_deletes_local_user_and_key(self):
        group = LocalGroup.objects.create(name="Guest")
        self.local.groups.add(group)
        PskEvent.objects.create(credential=self.local_key, action=PskEvent.Action.GENERATED)
        self.assertContains(self.client.get(reverse("local_user_edit", args=[self.local.pk])), self.local_url)
        self.assertContains(self.client.get(self.local_url), "Delete local user")
        self.assertTrue(LocalIdentity.objects.filter(pk=self.local.pk).exists())
        self.assertRedirects(self.approve(self.local_url), reverse("local_users"))
        self.assertFalse(LocalIdentity.objects.filter(pk=self.local.pk).exists())
        self.assertFalse(LocalPsk.objects.filter(pk=self.local_key.pk).exists())
        self.assertTrue(LocalGroup.objects.filter(pk=group.pk).exists())
        self.assertTrue(OperatorActivity.objects.filter(operator=self.admin, action="Local user deleted").exists())

    def test_confirmed_user_deletion_queues_retirement_and_worker_verifies_exact_removal(self):
        stale = self.client.get(self.local_url).context["approval"]
        placement = self.placement(local_key=self.local_key)
        self.assertContains(self.client.post(self.local_url, {"approval": stale}), "deployment changed", status_code=409)
        self.assertContains(self.client.get(self.local_url), "1 tracked Wi-Fi key placement")
        self.assertRedirects(self.approve(self.local_url), reverse("local_users"))
        self.assertFalse(LocalIdentity.objects.filter(pk=self.local.pk).exists())
        self.assertFalse(FortiGateKeyPlacement.objects.filter(pk=placement.pk).exists())
        self.assertTrue(FortiGateKeyRetirement.objects.filter(status="queued", entry="local").exists())
        with (
            patch.object(retirement, "profile_request", side_effect=[self.inventory(["local", "neighbor"]), self.inventory(["neighbor"])]),
            patch.object(retirement, "fortigate_access", return_value=nullcontext(("dummy-token", None))),
            patch.object(retirement, "remove_keys_from_profile") as remove,
        ):
            self.assertTrue(retirement.process_one())
        remove.assert_called_once_with(self.target.origin, "root", "dummy-token", None, "profile", [("Guest", "local")],
                                       skip_certificate_validation=False)
        self.assertFalse(FortiGateKeyRetirement.objects.exists())
        self.assertTrue(FortiGateKeyRemoval.objects.filter(entry="local", operator=self.admin).exists())

    def test_failed_retirement_appears_on_dashboard_and_can_be_retried(self):
        self.placement(local_key=self.local_key)
        self.approve(self.local_url)
        with patch.object(retirement, "profile_request", side_effect=DiscoveryError("Controller unreachable.")):
            self.assertTrue(retirement.process_one())
        dashboard = self.client.get(reverse("dashboard"))
        self.assertContains(dashboard, "Key retirement failed")
        url = reverse("fortigate_retirements")
        self.assertContains(self.client.get(url), "Controller unreachable.")
        self.assertRedirects(self.client.post(url), url)
        with patch.object(retirement, "profile_request", return_value=self.inventory(["neighbor"])), \
                patch.object(retirement, "remove_keys_from_profile") as remove:
            self.assertTrue(retirement.process_one())
        remove.assert_not_called()
        self.assertNotContains(self.client.get(reverse("dashboard")), "Key retirement failed")

    def test_mismatched_ownership_does_not_write_to_fortigate(self):
        self.placement(local_key=self.local_key)
        self.approve(self.local_url)
        with patch.object(retirement, "profile_request", return_value=self.inventory(["local"], vlan=11)), \
                patch.object(retirement, "remove_keys_from_profile") as remove:
            self.assertTrue(retirement.process_one())
        remove.assert_not_called()
        self.assertEqual(FortiGateKeyRetirement.objects.get().status, "failed")

    def test_unmarked_taco_entry_can_retire_but_conflicting_marker_still_blocks(self):
        entry = "taco-local-0123456789ab"
        self.placement(local_key=self.local_key, entry=entry, deployed_revision=1)
        self.approve(self.local_url)
        before = self.inventory([entry, "neighbor"], revisions={entry: 2})
        with patch.object(retirement, "profile_request", return_value=before), \
                patch.object(retirement, "remove_keys_from_profile") as remove:
            self.assertTrue(retirement.process_one())
        remove.assert_not_called()
        self.assertIn("revision marker", FortiGateKeyRetirement.objects.get().error)

        self.client.post(reverse("fortigate_retirements"))
        unmarked = self.inventory([entry, "neighbor"])
        with (
            patch.object(retirement, "profile_request", side_effect=[unmarked, self.inventory(["neighbor"])]),
            patch.object(retirement, "fortigate_access", return_value=nullcontext(("dummy-token", None))),
            patch.object(retirement, "remove_keys_from_profile") as remove,
        ):
            self.assertTrue(retirement.process_one())
        remove.assert_called_once()
        self.assertTrue(FortiGateKeyRemoval.objects.filter(entry=entry, operator=self.admin).exists())

    def test_script_error_falls_back_to_deleting_only_the_verified_entry(self):
        self.placement(local_key=self.local_key)
        self.approve(self.local_url)
        neighbor = {"name": "Other", "vlan": 20, "key_names": ["neighbor"], "key_count": 1}
        before = self.inventory(["local"])
        before["profiles"][0]["groups"].append(neighbor)
        after = {"profiles": [{"name": "profile", "groups": [neighbor]}]}
        with (
            patch.object(retirement, "profile_request", side_effect=[before, before, after]),
            patch.object(retirement, "fortigate_access", return_value=nullcontext(("dummy-token", None))),
            patch.object(retirement, "remove_keys_from_profile", side_effect=DiscoveryError("HTTP 500")),
            patch("infrastructure.fortigate.request_mpsk_json", return_value={"status": "success"}) as request,
        ):
            self.assertTrue(retirement.process_one())
        request.assert_called_once_with(
            self.target.origin, "root", "dummy-token", None,
            "/api/v2/cmdb/wireless-controller/mpsk-profile/profile/mpsk-group/Guest/mpsk-key/local",
            delete=True, skip_certificate_validation=False,
        )
        self.assertFalse(FortiGateKeyRetirement.objects.exists())

    def queue_two_local_retirements(self):
        second = LocalIdentity.objects.create(username="second", display_name="Second user")
        key = LocalPsk.objects.create(identity=second, ciphertext=b"dummy")
        self.placement(local_key=self.local_key)
        self.placement(local_key=key, entry="second", group="Second")
        url = reverse("directory_bulk_delete", args=["local-users"])
        preview = self.client.post(url, {"records": [self.local.pk, second.pk]})
        self.assertRedirects(self.client.post(url, {"approval": preview.context["approval"]}), reverse("local_users"))

    def test_bulk_fallback_skips_entries_the_failed_script_already_removed(self):
        self.queue_two_local_retirements()
        second = {"name": "Second", "vlan": 10, "key_names": ["second", "neighbor"], "key_count": 2}
        before = self.inventory(["local"])
        before["profiles"][0]["groups"].append(second)
        intermediate = {"profiles": [{"name": "profile", "groups": [second]}]}
        after = {"profiles": [{"name": "profile", "groups": [{**second, "key_names": ["neighbor"], "key_count": 1}]}]}
        with (
            patch.object(retirement, "profile_request", side_effect=[before, intermediate, after]),
            patch.object(retirement, "fortigate_access", return_value=nullcontext(("fixture", None))),
            patch.object(retirement, "remove_keys_from_profile", side_effect=DiscoveryError("HTTP 500")),
            patch.object(retirement, "delete_mpsk_key") as delete,
        ):
            self.assertTrue(retirement.process_one())
        delete.assert_called_once_with(self.target.origin, "root", "fixture", None, "profile", "Second", "second",
                                       skip_certificate_validation=False)
        self.assertFalse(FortiGateKeyRetirement.objects.exists())
        self.assertCountEqual(FortiGateKeyRemoval.objects.values_list("entry", flat=True), ["local", "second"])

    def test_bulk_fallback_keeps_only_the_entry_fortigate_denied_in_review(self):
        self.queue_two_local_retirements()
        second = {"name": "Second", "vlan": 10, "key_names": ["second"], "key_count": 1}
        before = self.inventory(["local"])
        before["profiles"][0]["groups"].append(second)
        with (
            patch.object(retirement, "profile_request", side_effect=[before, before, self.inventory(["local"])]),
            patch.object(retirement, "fortigate_access", return_value=nullcontext(("fixture", None))),
            patch.object(retirement, "remove_keys_from_profile", side_effect=DiscoveryError("HTTP 500")),
            patch.object(retirement, "delete_mpsk_key", side_effect=[DiscoveryError("HTTP 403"), None]) as delete,
        ):
            self.assertTrue(retirement.process_one())
        self.assertEqual(delete.call_count, 2)
        self.assertEqual(list(FortiGateKeyRemoval.objects.values_list("entry", flat=True)), ["second"])
        failed = FortiGateKeyRetirement.objects.get()
        self.assertEqual((failed.entry, failed.status, failed.error), ("local", "failed", "HTTP 403"))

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
        self.assertRedirects(self.approve(self.source_url), reverse("directory"))
        self.assertFalse(DirectoryConnection.objects.filter(pk=self.source.pk).exists())
        self.assertFalse(SyncRun.objects.filter(pk__in=[run.pk, queued.pk]).exists())
        self.assertFalse(RemotePsk.objects.filter(pk=key.pk).exists())
        self.assertTrue(other.identities.exists())
        self.assertTrue(OperatorActivity.objects.filter(operator=self.admin, action="Remote user source deleted").exists())

    def test_source_deletion_removes_policies_and_runs_and_retains_history(self):
        group = RemoteUserGroup.objects.create(connection=self.source, name="Mapped users")
        policy = DeploymentPolicy.objects.create(
            name="Guest policy", target=self.target, remote_group=group, vlan=10,
            group_limit=10, max_profile_groups=10, max_profile_keys=100,
        )
        SyncRun.objects.create(source=self.source.source, status=SyncRun.Status.RUNNING)
        key = RemotePsk.objects.create(connection=self.source, external_id="remote", ciphertext=b"dummy")
        self.placement(remote_key=key, policy=policy)
        prior_removal = FortiGateKeyRemoval.objects.create(
            target=self.target, policy=policy, remote_key=key, origin=self.target.origin, vdom="root",
            profile="profile", group="Guest", entry="prior", vlan=10,
        )
        delivery = PskDelivery.objects.create(first_remote_key=key, revision=1, recipient="guest@example.test")
        self.assertContains(self.client.get(self.source_url), "1 linked deployment policy")
        self.assertRedirects(self.approve(self.source_url), reverse("directory"))
        self.assertFalse(DeploymentPolicy.objects.filter(pk=policy.pk).exists())
        self.assertFalse(SyncRun.objects.filter(source=self.source.source).exists())
        prior_removal.refresh_from_db()
        delivery.refresh_from_db()
        self.assertIsNone(prior_removal.policy)
        self.assertIsNone(prior_removal.remote_key)
        self.assertEqual(delivery.status, "canceled")
        self.assertTrue(FortiGateKeyRetirement.objects.filter(entry="local").exists())

    def test_delete_remote_user_excludes_future_syncs_and_preserves_other_sources(self):
        run = SyncRun.objects.create(source=self.source.source, status=SyncRun.Status.SUCCEEDED)
        save_snapshot(run, MockWorkspace().fetch_snapshot())
        identity = run.identities.filter(suspended=False).first()
        group = RemoteUserGroup.objects.create(connection=self.source, name="Mapped users")
        RemoteGroupMember.objects.create(group=group, identity=identity)
        key = RemotePsk.objects.create(connection=self.source, external_id=identity.external_id, ciphertext=b"dummy")
        self.placement(remote_key=key)
        url = reverse("remote_user_delete", args=[identity.pk])
        self.assertContains(self.client.get(reverse("edit_remote_psk", args=[identity.pk])), url)
        self.assertRedirects(self.approve(url), f"{reverse('remote_users')}?source={self.source.source}")
        next_run = SyncRun.objects.create(source=self.source.source, status=SyncRun.Status.SUCCEEDED)
        save_snapshot(next_run, MockWorkspace().fetch_snapshot())
        self.assertTrue(next_run.identities.filter(external_id=identity.external_id).exists())
        self.assertFalse(next_run.identities.managed().filter(external_id=identity.external_id).exists())
        self.assertFalse(group.members.exists())
        self.assertIsNone(remote_psk.active_identity(self.source, identity.external_id))
        self.assertFalse(RemotePsk.objects.filter(pk=key.pk).exists())
        self.assertTrue(FortiGateKeyRetirement.objects.filter(entry="local").exists())
        self.assertTrue(RemoteUserExclusion.objects.filter(source=self.source.source).exists())
        root_ou = next_run.org_units.get(parent=None)
        RemoteGroupRule.objects.create(group=group, source_ou_id=root_ou.external_id, include_descendants=True)
        self.assertTrue(reconcile_source_memberships(self.source, next_run))
        self.assertFalse(group.members.filter(identity__external_id=identity.external_id).exists())
        with patch.object(remote_psk, "load_key", return_value=bytes(32)):
            issued, _ = remote_psk.issue_missing(DirectoryConnection.objects.filter(pk=self.source.pk), self.admin)
        self.assertGreater(issued, 0)
        self.assertFalse(RemotePsk.objects.filter(connection=self.source, external_id=identity.external_id).exists())
        other = SyncRun.objects.create(source="mock", status=SyncRun.Status.SUCCEEDED)
        save_snapshot(other, MockWorkspace().fetch_snapshot())
        self.assertTrue(other.identities.managed().filter(external_id=identity.external_id).exists())

    def test_group_deletion_clears_policy_but_leaves_members_and_their_credentials(self):
        local_group = LocalGroup.objects.create(name="Guest")
        remote_group = RemoteUserGroup.objects.create(connection=self.source, name="Remote guest")
        self.local.groups.add(local_group)
        policy = DeploymentPolicy.objects.create(
            name="Guest policy", target=self.target, local_group=local_group, vlan=10,
            group_limit=10, max_profile_groups=10, max_profile_keys=100,
        )
        self.placement(local_key=self.local_key, policy=policy)
        for kind, group in [("local", local_group), ("remote", remote_group)]:
            url = reverse(f"{kind}_group_delete", args=[group.pk])
            self.assertContains(self.client.get(reverse(f"{kind}_group_edit", args=[group.pk])), url)
            self.assertRedirects(self.approve(url), reverse("user_groups"))
            self.assertFalse(type(group).objects.filter(pk=group.pk).exists())
        self.assertTrue(LocalPsk.objects.filter(pk=self.local_key.pk).exists())
        self.assertFalse(DeploymentPolicy.objects.filter(pk=policy.pk).exists())
        self.assertTrue(FortiGateKeyRetirement.objects.filter(entry="local").exists())

    def test_administrator_and_csrf_are_required(self):
        for url in [self.local_url, self.source_url]:
            self.client.force_login(self.operator)
            self.assertEqual(self.client.get(url).status_code, 403)
            self.assertEqual(self.client.post(url).status_code, 403)
            csrf_client = Client(enforce_csrf_checks=True)
            csrf_client.force_login(self.admin)
            self.assertEqual(csrf_client.post(url).status_code, 403)

    def test_bulk_local_preview_is_read_only_and_requires_fresh_approval_after_deployment_change(self):
        second = LocalIdentity.objects.create(username="second", display_name="Second user")
        keep = LocalIdentity.objects.create(username="keep", display_name="Keep this user")
        url = reverse("directory_bulk_delete", args=["local-users"])
        self.assertContains(self.client.get(reverse("local_users")), url)
        preview = self.client.post(url, {"selected_ids": f"{self.local.pk},{second.pk}"})
        self.assertContains(preview, "2 selected")
        self.assertContains(preview, "Second user")
        self.assertEqual(LocalIdentity.objects.count(), 3)
        self.placement(local_key=self.local_key)
        stale = self.client.post(url, {"approval": preview.context["approval"]})
        self.assertContains(stale, "1 tracked Wi-Fi key placement", status_code=409)
        self.assertEqual(LocalIdentity.objects.count(), 3)
        self.assertRedirects(self.client.post(url, {"approval": stale.context["approval"]}), reverse("local_users"))
        self.assertEqual(list(LocalIdentity.objects.values_list("pk", flat=True)), [keep.pk])
        self.assertTrue(FortiGateKeyRetirement.objects.filter(entry="local").exists())
        self.assertTrue(OperatorActivity.objects.filter(operator=self.admin, action="Bulk deletion completed").exists())

    def test_bulk_remote_deletion_covers_users_without_keys_and_preserves_other_sources(self):
        other = DirectoryConnection.objects.create(name="Other source", provider="mock")
        run = SyncRun.objects.create(source=self.source.source, status=SyncRun.Status.SUCCEEDED)
        other_run = SyncRun.objects.create(source=other.source, status=SyncRun.Status.SUCCEEDED)
        for snapshot in [run, other_run]:
            save_snapshot(snapshot, MockWorkspace().fetch_snapshot())
        selected = list(run.identities.order_by("pk")[:2])
        url = reverse("directory_bulk_delete", args=["remote-users"])
        self.assertContains(self.client.get(reverse("remote_users") + f"?source={self.source.source}"), url)
        preview = self.client.post(url, {"records": [identity.pk for identity in selected]})
        self.assertContains(preview, "2 selected")
        self.assertRedirects(self.client.post(url, {"approval": preview.context["approval"]}), reverse("remote_users"))
        self.assertEqual(RemoteUserExclusion.objects.filter(source=self.source.source).count(), 2)
        self.assertEqual(run.identities.managed().count(), 3)
        self.assertEqual(other_run.identities.managed().count(), 5)

    def test_bulk_selects_local_and_remote_groups_and_multiple_named_sources(self):
        other = DirectoryConnection.objects.create(name="Second sample", provider="mock")
        keep = DirectoryConnection.objects.create(name="Keep source", provider="mock")
        local_group = LocalGroup.objects.create(name="Guest")
        remote_group = RemoteUserGroup.objects.create(connection=self.source, name="Guest")
        self.local.groups.add(local_group)
        url = reverse("directory_bulk_delete", args=["groups"])
        self.assertContains(self.client.get(reverse("user_groups")), url)
        preview = self.client.post(url, {"records": [f"local:{local_group.pk}", f"remote:{remote_group.pk}"]})
        self.assertContains(preview, "Guest · Local")
        self.assertContains(preview, "Guest · Sample")
        self.assertRedirects(self.client.post(url, {"approval": preview.context["approval"]}), reverse("user_groups"))
        self.assertFalse(LocalGroup.objects.exists())
        self.assertFalse(RemoteUserGroup.objects.exists())
        self.assertTrue(LocalPsk.objects.filter(pk=self.local_key.pk).exists())

        url = reverse("directory_bulk_delete", args=["sources"])
        self.assertContains(self.client.get(reverse("directory")), url)
        preview = self.client.post(url, {"records": [str(self.source.pk), str(other.pk)]})
        self.assertContains(preview, "2 selected")
        self.assertRedirects(self.client.post(url, {"approval": preview.context["approval"]}), reverse("directory"))
        self.assertEqual(list(DirectoryConnection.objects.values_list("pk", flat=True)), [keep.pk])

    def test_bulk_confirmation_is_bound_to_operator_and_kind(self):
        local = reverse("directory_bulk_delete", args=["local-users"])
        remote = reverse("directory_bulk_delete", args=["remote-users"])
        approval = self.client.post(local, {"users": [self.local.pk]}).context["approval"]
        self.assertRedirects(self.client.post(remote, {"approval": approval}), reverse("remote_users"))
        self.client.force_login(get_user_model().objects.create_superuser("other-admin"))
        self.assertRedirects(self.client.post(local, {"approval": approval}), reverse("local_users"))
        self.client.force_login(self.operator)
        self.assertEqual(self.client.post(local, {"users": [self.local.pk]}).status_code, 403)
        self.assertTrue(LocalIdentity.objects.filter(pk=self.local.pk).exists())
