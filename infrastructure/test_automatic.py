from contextlib import nullcontext
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import SmtpSettings
from credentials import delivery, psk, regeneration
from credentials.models import LocalPsk, PskDelivery, PskDeliverySettings, PskEvent, PskRegeneration, PskReplacementEmail, RemotePsk
from directory.models import DirectoryConnection, LocalGroup, LocalIdentity, RemoteGroupRule, RemoteUserGroup, SyncRun
from directory.providers import DirectorySnapshot, MockWorkspace
from directory.sync import process_one, queue_sync

from . import automatic, fortigate, preview_schedule
from .models import DeploymentPolicy, FortiGate, FortiGateKeyPlacement, FortiGateKeyRemoval, FortiGateRemovalThreshold
from .ownership import scope


class AutomaticReconciliationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        temporary = Path(cls.enterClassContext(TemporaryDirectory()))
        key = temporary / "psk.key"
        key.write_text("ab" * 32, encoding="ascii")
        cls.enterClassContext(override_settings(PSK_KEY_FILE=key))
        cls.source = DirectoryConnection.objects.create(name="Fixture", prepare_on_sync=True)
        cls.group = RemoteUserGroup.objects.create(connection=cls.source, name="Wi-Fi")
        cls.rule = RemoteGroupRule.objects.create(group=cls.group, source_group_id="wifi")
        cls.target = FortiGate.objects.create(name="Fixture Gate", origin="https://gate.example.test", vdom="root", profile="Campus")
        cls.policy = DeploymentPolicy.objects.create(
            **scope(cls.target), name="Campus Wi-Fi", remote_group=cls.group, vlan=217, allow_create=True,
            prefix="TACO-Guest", group_limit=50, max_profile_groups=10, max_profile_keys=500,
        )

    def sync(self, provider=None):
        run, _ = queue_sync(None, self.source.source)
        self.assertTrue(process_one(provider or MockWorkspace(), source=self.source.source))
        run.refresh_from_db()
        return run

    def test_source_applies_members_and_issues_all_active_keys_once(self):
        self.assertEqual(self.sync().status, SyncRun.Status.SUCCEEDED)
        self.assertEqual(RemotePsk.objects.filter(connection=self.source).count(), 4)
        self.assertSetEqual(set(self.group.members.values_list("identity__external_id", flat=True)), {"alex", "jordan"})
        previous = dict(RemotePsk.objects.values_list("external_id", "ciphertext"))
        self.assertEqual(self.sync().status, SyncRun.Status.SUCCEEDED)
        self.assertEqual(dict(RemotePsk.objects.values_list("external_id", "ciphertext")), previous)
        self.assertEqual(self.group.applications.count(), 1)

    def test_missing_mapping_keeps_last_successful_data(self):
        self.assertEqual(self.sync().status, SyncRun.Status.SUCCEEDED)
        RemoteGroupRule.objects.filter(pk=self.rule.pk).update(source_group_id="deleted", revision=2)
        failed = self.sync()
        self.assertEqual(failed.status, SyncRun.Status.FAILED)
        self.assertIn("mapped", failed.error)
        self.assertEqual(failed.identities.count(), 0)
        self.assertEqual(self.group.members.count(), 2)
        self.assertEqual(RemotePsk.objects.count(), 4)

    def test_preview_only_until_enabled_then_adds_remote_batch_with_readback(self):
        self.policy.deliver_new_remote_keys = True
        self.policy.save(update_fields=["deliver_new_remote_keys"])
        PskDeliverySettings.objects.create(pk=1, enabled=True)
        SmtpSettings.objects.create(
            pk=1, host="smtp.example.test", sender="taco@example.test", base_url="https://taco.example.test",
        )
        self.sync()
        schedule = self.target.fortigatepreviewschedule_set.get()
        inventory = {"profiles": [{"name": "Campus", "groups": []}]}

        def create(origin, vdom, token, ca_path, profile, group, vlan, keys, **options):
            inventory["profiles"][0]["groups"].append({
                "name": group, "vlan": vlan, "key_count": len(keys),
                "key_names": [entry for entry, _, _, _ in keys],
                "key_client_limits": {entry: {"mode": mode, "maximum": maximum} for entry, _, mode, maximum in keys},
            })

        with (
            patch("infrastructure.preview_schedule.read_inventory", side_effect=lambda *a, **kw: deepcopy(inventory)),
            patch("infrastructure.automatic.profile_request", side_effect=lambda *a, **kw: deepcopy(inventory)),
            patch("infrastructure.automatic.fortigate_access", return_value=nullcontext(("fixture", None))),
            patch("infrastructure.automatic.fortigate.create_group_with_keys", side_effect=create) as write,
        ):
            self.assertTrue(preview_schedule.process_one())
            self.assertFalse(automatic.process_one())
            self.assertFalse(PskDelivery.objects.exists())
            write.assert_not_called()
            schedule.auto_apply, schedule.change_pending_at = True, timezone.now()
            schedule.save(update_fields=["auto_apply", "change_pending_at"])
            self.assertTrue(preview_schedule.process_one())
            self.assertTrue(automatic.process_one())
            self.assertTrue(automatic.process_one())  # final inventory check
            self.assertFalse(automatic.process_one())
            write.assert_called_once()
        self.assertEqual(FortiGateKeyPlacement.objects.filter(target=self.target, deployed_revision=1).count(), 2)
        self.assertEqual(set(PskDelivery.objects.values_list("recipient", flat=True)), {"alex@example.test", "jordan@example.test"})

    def test_unconfirmed_write_pauses_and_is_not_retried(self):
        self.sync()
        self.target.fortigatepreviewschedule_set.update(auto_apply=True, auto_pending_at=timezone.now())
        inventory = {"profiles": [{"name": "Campus", "groups": []}]}
        with (
            patch("infrastructure.automatic.profile_request", return_value=inventory),
            patch("infrastructure.automatic.fortigate_access", return_value=nullcontext(("fixture", None))),
            patch("infrastructure.automatic.fortigate.create_group_with_keys", side_effect=fortigate.DiscoveryError("Fixture timeout.")) as write,
        ):
            self.assertTrue(automatic.process_one())
            self.assertFalse(automatic.process_one())
            write.assert_called_once()
        self.assertIn("Check live inventory", self.target.fortigatepreviewschedule_set.get().auto_issue)
        self.assertFalse(FortiGateKeyPlacement.objects.exists())

    def test_replaces_an_owned_revision_and_refuses_automatic_adoption(self):
        self.sync()
        key, neighbor = [RemotePsk.objects.get(connection=self.source, external_id=external_id) for external_id in ("alex", "jordan")]
        from .provisioning import key_entry_name

        names = {
            item.external_id: key_entry_name(self.target.pk, f"remote:{self.source.pk}:{item.external_id}", item.external_id)
            for item in (key, neighbor)
        }
        placement = FortiGateKeyPlacement.objects.create(
            **scope(self.target), remote_key=key, policy=self.policy, group="TACO-Guest-001", entry=names["alex"],
            vlan=217, deployed_revision=1,
        )
        PskDeliverySettings.objects.create(pk=1, enabled=True)
        SmtpSettings.objects.create(pk=1, host="smtp.example.test", sender="wifi@example.test")
        admin = get_user_model().objects.create_superuser("bulk-admin")
        job = regeneration.create_remote_preview(admin, {key.pk})
        job.plan["email_replacements"] = True
        job.status, job.run_at = PskRegeneration.Status.PENDING, timezone.now()
        job.save(update_fields=["plan", "status", "run_at"])
        self.assertTrue(regeneration.process_one())
        self.assertFalse(delivery.process_one())
        inventory = {"profiles": [{"name": "Campus", "groups": [{
            "name": placement.group, "vlan": 217, "key_count": 2,
            "key_names": list(names.values()),
            "key_client_limits": {name: {"mode": "default", "maximum": None} for name in names.values()},
        }]}]}
        confirmed = deepcopy(inventory)
        confirmed["profiles"][0]["groups"][0]["key_revisions"] = {placement.entry: 2}
        self.target.fortigatepreviewschedule_set.update(auto_replace=True)
        with (
            patch("infrastructure.preview_schedule.read_inventory", return_value=inventory),
            patch("infrastructure.automatic.profile_request", side_effect=[inventory, confirmed, confirmed]),
            patch("infrastructure.automatic.fortigate_access", return_value=nullcontext(("fixture", None))),
            patch("infrastructure.automatic.fortigate.replace_key_passphrase") as replace,
        ):
            self.assertTrue(preview_schedule.process_one())
            self.assertTrue(automatic.process_one())
            self.assertTrue(automatic.process_one())
            replace.assert_called_once()
            self.assertEqual(replace.call_args.args[-3], placement.entry)
        placement.refresh_from_db()
        self.assertEqual(placement.deployed_revision, 2)
        self.assertFalse(FortiGateKeyPlacement.objects.filter(remote_key=neighbor).exists())
        self.assertEqual(PskReplacementEmail.objects.get().confirmed_placement, placement)
        with patch("accounts.smtp.send") as send:
            self.assertTrue(delivery.process_one())
            self.assertFalse(delivery.process_one())
        self.assertEqual(send.call_args.args[3], ["alex@example.test"])

    def test_single_local_key_save_deploys_to_its_owned_placement_without_a_directory_sync(self):
        from .provisioning import key_entry_name

        group = LocalGroup.objects.create(name="Local staff")
        policy = DeploymentPolicy.objects.create(
            **scope(self.target), name="Local staff", local_group=group, vlan=210,
            group_limit=50, max_profile_groups=10, max_profile_keys=500,
        )
        user = LocalIdentity.objects.create(username="local-staff", display_name="Local staff")
        user.groups.add(group)
        admin = get_user_model().objects.create_superuser("replacement-admin")
        entry = key_entry_name(self.target.pk, user.pk, user.username)
        psk.save(user.pk, admin, "fixture-original-key", PskEvent.Action.MANUAL, 0)
        placement = FortiGateKeyPlacement.objects.create(
            **scope(self.target), local_key=LocalPsk.objects.get(identity=user), policy=policy,
            group="Local", entry=entry, vlan=210, deployed_revision=1,
        )
        self.target.fortigatepreviewschedule_set.update(auto_replace=True, change_pending_at=None)
        psk.save(user.pk, admin, "fixture-new-key", PskEvent.Action.MANUAL, 1)
        before = {"profiles": [{"name": "Campus", "groups": [{
            "name": "Local", "vlan": 210, "key_count": 1, "key_names": [entry],
            "key_client_limits": {entry: {"mode": "default", "maximum": None}},
        }]}]}
        after = deepcopy(before)
        after["profiles"][0]["groups"][0]["key_revisions"] = {entry: 2}
        with (
            patch("infrastructure.preview_schedule.read_inventory", side_effect=[before, after]),
            patch("infrastructure.automatic.profile_request", side_effect=[before, after, after]),
            patch("infrastructure.automatic.fortigate_access", return_value=nullcontext(("fixture", None))),
            patch("infrastructure.automatic.fortigate.replace_key_passphrase") as replace,
        ):
            self.assertTrue(preview_schedule.process_one())
            self.assertTrue(automatic.process_one())
            self.assertTrue(automatic.process_one())
            self.assertTrue(preview_schedule.process_one())
        replace.assert_called_once()
        self.assertEqual(replace.call_args.args[-3:], (entry, "fixture-new-key", 2))
        self.assertFalse(SyncRun.objects.exists())
        placement.refresh_from_db()
        self.assertEqual(placement.deployed_revision, 2)
        self.assertEqual(self.target.fortigatepreviewschedule_set.get().runs.first().result["counts"], {"No change": 1})

    def test_opted_in_local_policy_creates_and_reuses_group_then_queues_requested_email(self):
        group = LocalGroup.objects.create(name="Local guests")
        policy = DeploymentPolicy.objects.create(
            **scope(self.target), name="Local guests", local_group=group, vlan=210, allow_create=True,
            auto_provision_local=True, prefix="Guests", group_limit=50, max_profile_groups=10, max_profile_keys=500,
        )
        manual_group = LocalGroup.objects.create(name="Manual guests")
        DeploymentPolicy.objects.create(
            **scope(self.target), name="Manual guests", local_group=manual_group, vlan=211, allow_create=True,
            prefix="Manual", group_limit=50, max_profile_groups=10, max_profile_keys=500,
        )
        PskDeliverySettings.objects.create(pk=1, enabled=True)
        SmtpSettings.objects.create(pk=1, host="smtp.example.test", sender="wifi@example.test")
        admin = get_user_model().objects.create_superuser("guest-admin")
        self.client.force_login(admin)
        inventory = {"profiles": [{"name": "Campus", "groups": []}]}

        def add_user(username, user_group, *, email=False):
            response = self.client.post(reverse("local_user_new"), {
                "username": username, "display_name": username, "email": f"{username}@example.test", "enabled": "on",
                "groups": [user_group.pk], "psk_mode": "manual", "manual-key": "fixture-guest-key",
                "email_first_key": "on" if email else "",
            })
            self.assertEqual(response.status_code, 302)
            return LocalIdentity.objects.get(username=username)

        def append_keys(group_inventory, keys):
            for entry, _, mode, maximum in keys:
                group_inventory["key_names"].append(entry)
                group_inventory["key_client_limits"][entry] = {"mode": mode, "maximum": maximum}
                group_inventory["key_count"] += 1

        def create(origin, vdom, token, ca_path, profile, name, vlan, keys, **options):
            destination = {"name": name, "vlan": vlan, "key_count": 0, "key_names": [], "key_client_limits": {}}
            inventory["profiles"][0]["groups"].append(destination)
            append_keys(destination, keys)

        def add(origin, vdom, token, ca_path, profile, name, keys, **options):
            destination, = inventory["profiles"][0]["groups"]
            self.assertEqual(name, destination["name"])
            append_keys(destination, keys)

        manual = add_user("manual", manual_group)
        first = add_user("first", group, email=True)
        with (
            patch.object(preview_schedule, "read_inventory", side_effect=lambda *args, **kwargs: deepcopy(inventory)),
            patch.object(automatic, "profile_request", side_effect=lambda *args, **kwargs: deepcopy(inventory)),
            patch.object(automatic, "fortigate_access", return_value=nullcontext(("fixture", None))),
            patch.object(fortigate, "create_group_with_keys", side_effect=create) as create_group,
            patch.object(fortigate, "add_keys_to_group", side_effect=add) as add_keys,
        ):
            self.assertFalse(PskDelivery.objects.exists())
            self.assertTrue(preview_schedule.process_one())
            self.assertTrue(automatic.process_one())
            self.assertTrue(automatic.process_one())
            self.assertTrue(preview_schedule.process_one())
            second = add_user("second", group)
            self.assertTrue(preview_schedule.process_one())
            self.assertTrue(automatic.process_one())
        create_group.assert_called_once()
        add_keys.assert_called_once()
        policy.refresh_from_db()
        self.assertEqual(policy.approved_groups, ["Guests-001"])
        self.assertCountEqual(FortiGateKeyPlacement.objects.values_list("local_key__identity_id", flat=True), [first.pk, second.pk])
        self.assertFalse(FortiGateKeyPlacement.objects.filter(local_key__identity=manual).exists())
        self.assertFalse(SyncRun.objects.exists())
        self.assertEqual(PskDelivery.objects.get().recipient, first.email)
        first.refresh_from_db()
        self.assertEqual(first.first_key_email_recipient, "")

    def test_removals_apply_below_threshold_and_hold_above_it(self):
        self.sync()
        key = RemotePsk.objects.get(connection=self.source, external_id="alex")
        placement = FortiGateKeyPlacement.objects.create(
            **scope(self.target), remote_key=key, policy=self.policy, group="TACO-Guest-001", entry="old-alex",
            vlan=217, deployed_revision=1,
        )
        snapshot = MockWorkspace().fetch_snapshot()
        with patch.object(MockWorkspace, "fetch_snapshot", return_value=DirectorySnapshot(
            snapshot.org_units, snapshot.groups, snapshot.users, tuple(row for row in snapshot.memberships if row[0] != "alex"),
        )):
            self.assertEqual(self.sync().status, SyncRun.Status.SUCCEEDED)
        threshold = FortiGateRemovalThreshold.objects.create(**scope(self.target), max_removals=0, max_percent=100)
        self.target.fortigatepreviewschedule_set.update(auto_apply=True, auto_pending_at=timezone.now())
        inventory = {"profiles": [{"name": "Campus", "groups": [
            {"name": placement.group, "vlan": 217, "key_names": [placement.entry], "key_count": 1},
        ]}]}
        with (
            patch("infrastructure.automatic.profile_request", return_value=inventory),
            patch("infrastructure.automatic.writable_changes", return_value=({}, [])),
            patch("infrastructure.automatic.remove_batch") as remove,
        ):
            self.assertTrue(automatic.process_one())
            remove.assert_not_called()
        schedule = self.target.fortigatepreviewschedule_set.get()
        self.assertEqual(schedule.auto_held_placements, [placement.pk])

        threshold.max_removals = 1
        threshold.save()
        # A formerly held removal still requires review after the limits change.
        schedule.auto_pending_at = timezone.now()
        schedule.save(update_fields=["auto_pending_at"])
        with (
            patch("infrastructure.automatic.profile_request", return_value=inventory),
            patch("infrastructure.automatic.writable_changes", return_value=({}, [])),
            patch("infrastructure.automatic.remove_batch") as remove,
        ):
            self.assertTrue(automatic.process_one())
            remove.assert_not_called()
        schedule.auto_held_placements = []
        schedule.auto_pending_at = timezone.now()
        schedule.save(update_fields=["auto_held_placements", "auto_pending_at"])
        after = deepcopy(inventory)
        after["profiles"][0]["groups"][0].update(key_names=[], key_count=0)
        with (
            patch("infrastructure.automatic.profile_request", side_effect=[inventory, after]),
            patch("infrastructure.automatic.fortigate_access", return_value=nullcontext(("fixture", None))),
            patch("infrastructure.automatic.fortigate.remove_keys_from_profile") as remove,
        ):
            self.assertTrue(automatic.process_one())
            remove.assert_called_once()
        self.assertFalse(FortiGateKeyPlacement.objects.filter(pk=placement.pk).exists())
        self.assertTrue(FortiGateKeyRemoval.objects.filter(remote_key=key).exists())
