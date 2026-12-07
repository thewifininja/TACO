from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from credentials.models import LocalPsk
from directory.models import DirectoryConnection, LocalGroup, LocalIdentity, RemoteGroupMember, RemoteUserGroup, SyncRun
from directory.providers import MockWorkspace
from directory.sync import latest_success, process_one, queue_sync

from .models import DeploymentPolicy, FortiGate
from .provisioning import key_entry_name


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

        response = self.client.get(self.url, {"view": "users"})
        rows = list(response.context["page"])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].winner, staff_policy)
        self.assertEqual(rows[0].matches, [staff_policy, students_policy])
        self.assertContains(response, "Local PSK available")
        self.assertNotContains(response, "demo-encrypted-value")

        students_policy.priority = 10
        students_policy.save(update_fields=["priority"])
        response = self.client.get(self.url, {"view": "users"})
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

        response = self.client.get(self.url, {"view": "users"})
        rows = list(response.context["page"])
        self.assertEqual([row.person.source for row in rows], ["Source 1", "Source 2"])
        self.assertEqual([len(row.matches) for row in rows], [2, 2])
        self.assertEqual([row.status for row in rows], [
            "Remote PSK issuance pending", "Source needs a successful sync",
        ])
        self.assertEqual([row.winner.name for row in rows], ["Staff 1", "Staff 2"])
        self.assertFalse(LocalPsk.objects.exists())

    def test_single_local_key_check_uses_live_inventory_and_blocks_collisions(self):
        from unittest.mock import patch

        staff = LocalGroup.objects.create(name="Staff")
        identity = LocalIdentity.objects.create(username="alex", display_name="Alex")
        identity.groups.add(staff)
        LocalPsk.objects.create(identity=identity, ciphertext=b"demo-encrypted-value", key_fingerprint="demo")
        policy = self.policy("Staff access", priority=10, vlan=911, local_group=staff)
        policy.approved_groups = ["Lab", "Wrong VLAN"]
        policy.save(update_fields=["approved_groups"])
        named_entry = key_entry_name(self.target.pk, identity.pk, identity.username)
        self.assertRegex(named_entry, r"^taco-alex-[0-9a-f]{12}$")
        lab = {"name": "Lab", "vlan": 911, "key_count": 0, "key_names": []}
        inventory = {"profiles": [{"name": "Campus", "groups": [
            {"name": "Wrong VLAN", "vlan": 912, "key_count": 0, "key_names": []},
            lab,
        ]}]}
        with patch("infrastructure.views.profile_request", return_value=inventory) as discover:
            self.assertContains(self.client.get(self.url, {"view": "users"}), "Check FortiGate")
            discover.assert_not_called()
            response = self.client.post(self.url, {"identity": identity.pk})
            discover.assert_called_once_with(self.target, include_key_names=True)
            self.assertContains(response, named_entry)
            self.assertNotContains(response, "demo-encrypted-value")
            self.assertEqual(response.context["addition"].group, "Lab")

            lab.update(key_count=1, key_names=[named_entry.upper()])
            self.assertContains(self.client.post(self.url, {"identity": identity.pk}), "already exists")
            identity.username = "alex-renamed"
            identity.save(update_fields=["username"])
            self.assertContains(self.client.post(self.url, {"identity": identity.pk}), "already exists")
            lab["key_names"] = [f"taco-{self.target.pk.hex[:12]}-{identity.pk:x}"]
            self.assertContains(self.client.post(self.url, {"identity": identity.pk}), "already exists")
            long_name = key_entry_name(self.target.pk, identity.pk, "A" * 150)
            self.assertEqual(len(long_name), 35)
            self.assertRegex(long_name, r"^taco-aaaaaaaaaaaaaaaaa-[0-9a-f]{12}$")
            del lab["key_names"]
            self.assertContains(self.client.post(self.url, {"identity": identity.pk}), "complete key names")

            discover.reset_mock()
            identity.enabled = False
            identity.save(update_fields=["enabled"])
            self.assertContains(self.client.post(self.url, {"identity": identity.pk}), "Select an enabled local user")
            discover.assert_not_called()

    def test_group_creation_requires_current_explicit_approval(self):
        from pathlib import Path
        from secrets import token_hex
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        from accounts.models import SmtpSettings
        from credentials import delivery, psk
        from credentials.models import PskDelivery, PskDeliverySettings, PskEvent

        staff = LocalGroup.objects.create(name="Staff")
        identity = LocalIdentity.objects.create(username="test-user", display_name="Test User", email="guest@example.test")
        SmtpSettings.objects.create(pk=1, host="smtp.example.test", sender="wifi@example.test")
        PskDeliverySettings.objects.create(pk=1, enabled=True)
        identity.groups.add(staff)
        policy = self.policy("Lab access", priority=10, vlan=210, local_group=staff)
        policy.allow_create = True
        policy.prefix = "Lab"
        policy.client_limit_mode = "specified"
        policy.max_key_clients = 3
        policy.save(update_fields=["allow_create", "prefix", "client_limit_mode", "max_key_clients"])
        empty = {"profiles": [{"name": "Campus", "groups": []}]}
        key_name = key_entry_name(self.target.pk, identity.pk, identity.username)
        expected = {"profiles": [{"name": "Campus", "groups": [
            {
                "name": "Lab-001", "vlan": 210, "key_count": 1, "key_names": [key_name],
                "key_client_limits": {key_name: {"mode": "specified", "maximum": 2}},
            },
        ]}]}
        with TemporaryDirectory() as temporary:
            key_file = Path(temporary, "key")
            key_file.write_text(token_hex(32))
            with (
                self.settings(PSK_KEY_FILE=key_file),
                patch("infrastructure.views.profile_request", return_value=empty) as discover,
                patch("infrastructure.views.fortigate_access") as access,
                patch("infrastructure.views.create_group_with_key") as create,
            ):
                access.return_value.__enter__.return_value = ("fixture", None)
                psk.save(identity.pk, self.admin, "initial-passphrase", PskEvent.Action.MANUAL, 0)
                profile_preview = self.client.get(self.url)
                self.assertContains(profile_preview, "Review key addition")
                self.assertContains(profile_preview, f'name="identity" value="{identity.pk}"')
                proposal = self.client.post(f"{self.url}?view=users", {"identity": identity.pk})
                self.assertContains(proposal, "Apply one group and key")
                self.assertContains(proposal, "3 concurrent clients max")
                self.assertNotContains(proposal, "initial-passphrase")
                create.assert_not_called()

                psk.save(identity.pk, self.admin, "changed-passphrase", PskEvent.Action.MANUAL, 1)
                stale = self.client.post(self.url, {"approval": proposal.context["approval"]})
                self.assertContains(stale, "proposed addition changed")
                create.assert_not_called()

                inherited = self.client.post(self.url, {"identity": identity.pk})
                self.assertContains(inherited, "3 concurrent clients max · Deployment policy")
                psk.save_constraints(identity.pk, self.admin, mode="specified", maximum=2, expected_revision=0)
                outdated = self.client.post(self.url, {"approval": inherited.context["approval"]})
                self.assertContains(outdated, "proposed addition changed")
                create.assert_not_called()

                fresh = self.client.post(self.url, {"identity": identity.pk})
                self.assertContains(fresh, "2 concurrent clients max · Key override")
                self.assertContains(fresh, "Email the Wi-Fi key after FortiGate verifies it")
                params = {"approval": fresh.context["approval"], "email_key": "on"}
                LocalIdentity.objects.filter(pk=identity.pk).update(email="updated@example.test")
                self.assertContains(self.client.post(self.url, params), "email address or delivery settings changed")
                create.assert_not_called()
                self.assertFalse(PskDelivery.objects.exists())
                LocalIdentity.objects.filter(pk=identity.pk).update(email=identity.email)
                discover.side_effect = [empty, expected, expected]
                applied = self.client.post(self.url, params)
                self.assertRedirects(applied, f"{self.url}?view=users")
                create.assert_called_once()
                self.assertEqual(create.call_args.args[-1], "changed-passphrase")
                self.assertEqual(create.call_args.args[-2].max_key_clients, 2)
                replay = self.client.post(self.url, params)
                self.assertContains(replay, "already exists")
                self.assertEqual(create.call_count, 1)
                self.assertEqual(PskDelivery.objects.count(), 1)
                with patch("accounts.smtp.send") as send:
                    self.assertTrue(delivery.process_one())
                    send.assert_called_once()
                    self.assertEqual(send.call_args.args[3], [identity.email])

    def test_user_creation_email_preference_queues_only_after_verified_first_deployment(self):
        from contextlib import nullcontext
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        from accounts.models import SmtpSettings
        from credentials import delivery
        from credentials.models import PskDelivery, PskDeliverySettings

        staff = LocalGroup.objects.create(name="Staff")
        policy = self.policy("Guest access", priority=10, vlan=210, local_group=staff)
        policy.allow_create, policy.prefix = True, "Guest"
        policy.save(update_fields=["allow_create", "prefix"])
        SmtpSettings.objects.create(pk=1, host="smtp.example.test", sender="wifi@example.test")
        PskDeliverySettings.objects.create(pk=1, enabled=True)
        empty = {"profiles": [{"name": "Campus", "groups": []}]}

        with TemporaryDirectory() as temporary:
            key_file = Path(temporary, "key")
            key_file.write_text("ab" * 32, encoding="ascii")
            with (
                self.settings(PSK_KEY_FILE=key_file),
                patch("infrastructure.views.profile_request", return_value=empty) as discover,
                patch("infrastructure.views.fortigate_access", return_value=nullcontext(("fixture", None))),
                patch("infrastructure.views.create_group_with_key"),
            ):
                new = reverse("local_user_new")
                self.assertContains(self.client.get(new), "Email the Wi-Fi key after its first FortiGate deployment")
                values = {
                    "username": "guest", "display_name": "Guest", "enabled": "on", "groups": [staff.pk],
                    "psk_mode": "manual", "manual-key": "fixture-guest-passphrase", "email_first_key": "on",
                    "email_first_key_control": "1",
                }
                self.assertContains(self.client.post(new, values), "Enter an email address")
                self.assertEqual(self.client.post(new, {**values, "email": "guest@example.test"}).status_code, 302)
                identity = LocalIdentity.objects.get(username="guest")
                self.assertEqual(identity.first_key_email_recipient, identity.email)
                self.assertFalse(PskDelivery.objects.exists())

                review = self.client.post(self.url, {"identity": identity.pk})
                self.assertContains(review, "The Wi-Fi key will be emailed")
                plan = {"approval": review.context["approval"]}
                self.assertContains(self.client.post(self.url, plan), "could not be confirmed")
                self.assertFalse(PskDelivery.objects.exists())
                identity.refresh_from_db()
                self.assertEqual(identity.first_key_email_recipient, identity.email)

                entry = key_entry_name(self.target.pk, identity.pk, identity.username)
                confirmed = {"profiles": [{"name": "Campus", "groups": [{
                    "name": "Guest-001", "vlan": 210, "key_count": 1, "key_names": [entry],
                }]}]}
                discover.side_effect = [empty, confirmed, confirmed]
                self.assertRedirects(self.client.post(self.url, plan), f"{self.url}?view=users")
                self.assertContains(self.client.post(self.url, plan), "already exists")
                identity.refresh_from_db()
                self.assertEqual(identity.first_key_email_recipient, "")
                self.assertEqual(PskDelivery.objects.count(), 1)
                with patch("accounts.smtp.send") as send:
                    self.assertTrue(delivery.process_one())
                    self.assertFalse(delivery.process_one())
                self.assertEqual(send.call_args.args[3], [identity.email])

    def test_whole_policy_preview_accounts_for_capacity_and_existing_entries(self):
        from unittest.mock import patch

        staff = LocalGroup.objects.create(name="Staff")
        blockers = LocalGroup.objects.create(name="Conflicting")
        names = ("add-existing", "add-new", "over-capacity", "update", "unchanged", "disabled", "missing", "conflict")
        users = {
            name: LocalIdentity.objects.create(username=name, display_name=name, enabled=name != "disabled")
            for name in names
        }
        staff.identities.add(*users.values())
        blockers.identities.add(users["conflict"])
        for name in names:
            if name != "missing":
                LocalPsk.objects.create(
                    identity=users[name], ciphertext=b"demo-encrypted-value", key_fingerprint="demo",
                    client_limit_mode="specified" if name == "update" else None,
                    max_key_clients=2 if name == "update" else None,
                )

        policy = self.policy("Staff access", priority=10, vlan=210, local_group=staff)
        policy.approved_groups = ["Existing"]
        policy.allow_create = True
        policy.prefix = "Staff"
        policy.group_limit = 4
        policy.group_headroom = 1
        policy.max_profile_keys = 4
        policy.save()
        self.policy("Conflicting access", priority=10, vlan=217, local_group=blockers)
        entries = [key_entry_name(self.target.pk, users[name].pk, name) for name in ("update", "unchanged")]
        inventory = {"profiles": [{"name": "Campus", "groups": [{
            "name": "Existing", "vlan": 210, "key_count": 2, "key_names": entries,
            "key_client_limits": {entry: {"mode": "default", "maximum": 256} for entry in entries},
        }]}]}
        with patch("infrastructure.views.profile_request", return_value=inventory) as discover:
            response = self.client.get(self.url, {"policy": policy.pk})
        discover.assert_called_once_with(self.target, include_key_names=True)
        plan = {change.person.identifier: change for change in response.context["policy_preview"]}
        self.assertEqual(plan["add-existing"].group, "Existing")
        self.assertEqual(plan["add-new"].group, "Staff-001")
        self.assertEqual(plan["over-capacity"].action, "Blocked")
        self.assertEqual(plan["update"].action, "Update")
        self.assertTrue(plan["update"].override)
        self.assertEqual(plan["unchanged"].action, "No change")
        self.assertEqual(plan["disabled"].reason, "The local user is disabled.")
        self.assertEqual(plan["missing"].reason, "The user needs a Wi-Fi key.")
        self.assertEqual(plan["conflict"].reason, "Priority conflict.")
        self.assertEqual(dict(response.context["policy_counts"]), {"Add": 2, "Update": 1, "No change": 1, "Blocked": 4})
        self.assertNotContains(response, "demo-encrypted-value")
        self.assertNotContains(response, 'name="approval"')

        inventory["profiles"][0]["groups"][0]["key_names"] = None
        with patch("infrastructure.views.profile_request", return_value=inventory):
            response = self.client.post(self.url, {"local_policy": policy.pk})
        self.assertContains(response, "did not return complete key names")
        self.assertIsNone(response.context["policy_preview"])

    def test_profile_preview_resolves_overlap_and_shares_capacity_across_policies(self):
        from unittest.mock import patch

        groups = [LocalGroup.objects.create(name=label) for label in ("Staff", "Guests")]
        policies = [
            self.policy(group.name, priority=index + 1, vlan=210 + index, local_group=group)
            for index, group in enumerate(groups)
        ]
        for policy in policies:
            policy.max_profile_keys = 3
            policy.allow_create = True
            policy.prefix = "Campus"
            policy.save()
        for name, memberships in (("Overlap", groups), ("Staff only", groups[:1]),
                                  ("First guest", groups[1:]), ("Second guest", groups[1:])):
            user = LocalIdentity.objects.create(username=name.lower().replace(" ", "-"), display_name=name)
            user.groups.add(*memberships)
            LocalPsk.objects.create(identity=user, ciphertext=b"dummy", key_fingerprint="fixture")

        inventory = {"profiles": [{"name": "Campus", "groups": []}]}
        with patch("infrastructure.views.profile_request", return_value=inventory) as discover:
            response = self.client.get(self.url)
        discover.assert_called_once_with(self.target, include_key_names=True)
        self.assertContains(response, "Proposed changes")
        self.assertContains(response, "All deployment policies")
        changes = response.context["policy_preview"]
        self.assertEqual(len(changes), 4)
        self.assertEqual(
            [(change.person.name, change.action, change.group, change.policy) for change in changes],
            [("First guest", "Add", "Campus-002", policies[1]),
             ("Overlap", "Add", "Campus-001", policies[0]),
             ("Second guest", "Blocked", "", policies[1]),
             ("Staff only", "Add", "Campus-001", policies[0])],
        )

    def test_whole_remote_policy_plans_only_applied_members_with_keys(self):
        from unittest.mock import patch

        from credentials.models import RemotePsk

        connection = DirectoryConnection.objects.create(name="Workspace")
        queue_sync(self.admin, connection.source)
        self.assertTrue(process_one(MockWorkspace(), source=connection.source))
        snapshot = latest_success(connection.source)
        group = RemoteUserGroup.objects.create(name="Remote Wi-Fi", connection=connection)
        for name in ("alex", "casey"):
            RemoteGroupMember.objects.create(group=group, identity=snapshot.identities.get(external_id=name))
        for name in ("alex", "sam"):
            RemotePsk.objects.create(
                connection=connection, external_id=name, ciphertext=b"private-key-fixture", key_fingerprint="fixture",
            )
        policy = self.policy("Remote policy", priority=10, vlan=210, remote_group=group)
        policy.allow_create = True
        policy.prefix = "Remote"
        policy.save(update_fields=["allow_create", "prefix"])
        inventory = {"profiles": [{"name": "Campus", "groups": []}]}
        with patch("infrastructure.views.profile_request", return_value=inventory) as discover:
            response = self.client.post(self.url, {"policy": policy.pk})
        discover.assert_called_once_with(self.target, include_key_names=True)
        rows = {change.person.external_id: change for change in response.context["policy_preview"]}
        self.assertEqual(set(rows), {"alex", "casey"})
        self.assertEqual(rows["alex"].action, "Add")
        self.assertEqual(rows["alex"].group, "Remote-001")
        self.assertRegex(rows["alex"].entry, r"^taco-alex-[0-9a-f]{12}$")
        self.assertEqual(rows["casey"].reason, "The user needs a Wi-Fi key.")
        self.assertNotContains(response, "private-key-fixture")
        self.assertNotContains(response, 'name="approval"')

        retry, _ = queue_sync(self.admin, connection.source)
        SyncRun.objects.filter(pk=retry.pk).update(status=SyncRun.Status.FAILED)
        with patch("infrastructure.views.profile_request", return_value=inventory):
            response = self.client.post(self.url, {"policy": policy.pk})
        self.assertEqual(dict(response.context["policy_counts"])["Blocked"], 2)
        self.assertContains(response, "Source needs a successful sync.")

    def test_remote_group_apply_creates_all_approved_keys_and_blocks_replay(self):
        from pathlib import Path
        from secrets import token_hex
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        from credentials import remote_psk

        connection = DirectoryConnection.objects.create(name="Workspace")
        queue_sync(self.admin, connection.source)
        self.assertTrue(process_one(MockWorkspace(), source=connection.source))
        snapshot = latest_success(connection.source)
        group = RemoteUserGroup.objects.create(name="Remote Wi-Fi", connection=connection)
        for identity in snapshot.identities.filter(external_id__in=["alex", "casey"]):
            RemoteGroupMember.objects.create(group=group, identity=identity)
        policy = self.policy("Remote policy", priority=10, vlan=210, remote_group=group)
        policy.allow_create = True
        policy.prefix = "Remote"
        policy.save(update_fields=["allow_create", "prefix"])
        empty = {"profiles": [{"name": "Campus", "groups": []}]}
        with TemporaryDirectory() as temporary:
            key_path = Path(temporary, "psk")
            key_path.write_text(token_hex(32))
            with (
                self.settings(PSK_KEY_FILE=key_path),
                patch("infrastructure.views.profile_request", return_value=empty) as discover,
                patch("infrastructure.views.fortigate_access") as access,
                patch("infrastructure.views.create_group_with_keys") as create,
            ):
                remote_psk.issue_missing(DirectoryConnection.objects.filter(pk=connection.pk), self.admin)
                access.return_value.__enter__.return_value = ("fixture", None)
                preview = self.client.get(self.url)
                self.assertContains(preview, "Apply remote additions")
                stale = preview.context["remote_batches"][0]["approval"]
                remote_psk.save_constraints(connection.pk, "alex", self.admin, mode="specified", maximum=2, expected_revision=0)
                rejected = self.client.post(self.url, {"remote_approval": stale})
                self.assertContains(rejected, "proposal changed")
                create.assert_not_called()
                preview = self.client.get(self.url)
                self.assertContains(preview, "2 concurrent clients max")
                self.assertContains(preview, "Key override")
                entries = [change.entry for change in preview.context["policy_preview"]]
                live = {"profiles": [{"name": "Campus", "groups": [{
                    "name": "Remote-001", "vlan": 210, "key_names": entries, "key_count": 2,
                    "key_client_limits": {
                        change.entry: {"mode": "specified", "maximum": 2} if change.override
                        else {"mode": "default", "maximum": 256}
                        for change in preview.context["policy_preview"]
                    },
                }]}]}
                discover.side_effect = [empty, live, live, live]
                approval = {"remote_approval": preview.context["remote_batches"][0]["approval"]}
                self.assertRedirects(self.client.post(self.url, approval), self.url)
                create.assert_called_once()
                self.assertCountEqual([key[0] for key in create.call_args.args[-1]], entries)
                self.assertCountEqual([key[2:] for key in create.call_args.args[-1]], [("specified", 2), ("default", None)])
                self.assertContains(self.client.post(self.url, approval), "already applied")
                create.assert_called_once()

    def test_adopt_existing_key_and_approve_only_its_limit_change(self):
        from unittest.mock import patch

        from . import preview_schedule
        from .models import FortiGateKeyPlacement

        staff = LocalGroup.objects.create(name="Lab")
        person = LocalIdentity.objects.create(username="pilot", display_name="Pilot")
        person.groups.add(staff)
        key = LocalPsk.objects.create(identity=person, ciphertext=b"ciphertext", key_fingerprint="fixture")
        policy = self.policy("Lab", priority=1, vlan=210, local_group=staff)
        entry = key_entry_name(self.target.pk, person.pk, person.username)
        before = {"profiles": [{"name": "Campus", "groups": [{
            "name": "Lab", "vlan": 210, "key_names": [entry, "neighbor"], "key_count": 2,
            "key_client_limits": {name: {"mode": "default", "maximum": 256} for name in (entry, "neighbor")},
        }]}]}
        after = {"profiles": [{"name": "Campus", "groups": [{
            "name": "Lab", "vlan": 210, "key_names": [entry, "neighbor"], "key_count": 2,
            "key_client_limits": {
                entry: {"mode": "specified", "maximum": 2},
                "neighbor": {"mode": "default", "maximum": 256},
            },
        }]}]}
        with (
            patch("infrastructure.views.profile_request", return_value=before) as discover,
            patch("infrastructure.views.fortigate_access") as access,
            patch("infrastructure.views.update_key_client_limit") as update,
        ):
            access.return_value.__enter__.return_value = ("fixture", None)
            proposal = self.client.post(self.url, {"policy": policy.pk})
            self.assertContains(proposal, "Confirm ownership")
            signed = proposal.context["policy_preview"][0].management_approval
            self.assertRedirects(self.client.post(self.url, {"management_approval": signed}), self.url)
            self.assertEqual(FortiGateKeyPlacement.objects.get().local_key, key)
            FortiGateKeyPlacement.objects.filter(local_key=key).update(deployed_revision=key.revision)
            update.assert_not_called()
            key.client_limit_mode = "specified"
            key.max_key_clients = 2
            key.save(update_fields=["client_limit_mode", "max_key_clients"])
            with patch.object(preview_schedule, "read_inventory", return_value=before):
                self.assertTrue(preview_schedule.process_one())
            self.assertContains(self.client.get(reverse("dashboard")), "FortiGate changes to review")
            proposal = self.client.post(self.url, {"policy": policy.pk})
            self.assertContains(proposal, "Apply client limit")
            signed = proposal.context["policy_preview"][0].management_approval
            discover.side_effect = [before, after, after, after]
            self.assertRedirects(self.client.post(self.url, {"management_approval": signed}), self.url)
            self.assertEqual(update.call_args.args[-4:], ("Lab", entry, "specified", 2))
            with patch.object(preview_schedule, "read_inventory", return_value=after):
                self.assertTrue(preview_schedule.process_one())
            self.assertNotContains(self.client.get(reverse("dashboard")), "FortiGate changes to review")
            self.assertContains(self.client.post(self.url, {"management_approval": signed}), "proposal changed")
            update.assert_called_once()

    def test_remote_removal_requires_current_applied_mapping_and_verifies_neighbors(self):
        from unittest.mock import patch

        from credentials.models import RemotePsk
        from directory.models import RemoteGroupApply, RemoteGroupRule

        from .models import FortiGateKeyPlacement, FortiGateKeyRemoval, FortiGateRemovalThreshold

        connection = DirectoryConnection.objects.create(name="Workspace")
        queue_sync(self.admin, connection.source)
        self.assertTrue(process_one(MockWorkspace(), source=connection.source))
        snapshot = latest_success(connection.source)
        group = RemoteUserGroup.objects.create(name="Remote Wi-Fi", connection=connection)
        rule = RemoteGroupRule.objects.create(group=group, source_group_id="wifi")
        key = RemotePsk.objects.create(connection=connection, external_id="alex", key_fingerprint="fixture")
        policy = self.policy("Remote policy", priority=10, vlan=210, remote_group=group)
        FortiGateRemovalThreshold.objects.create(
            target=self.target, origin=self.target.origin, vdom=self.target.vdom,
            profile=self.target.profile, max_percent=100,
        )
        placement = FortiGateKeyPlacement.objects.create(
            target=self.target, policy=policy, origin=self.target.origin, profile=self.target.profile,
            vdom=self.target.vdom, vlan=210, group="Remote", entry="old-key", remote_key=key, recorded_by=self.admin,
        )
        entry = {"name": "Remote", "vlan": 210, "key_count": 2, "key_names": ["old-key", "neighbor"],
                 "key_client_limits": {name: {"mode": "default", "maximum": 256} for name in ("old-key", "neighbor")}}
        before = {"profiles": [{"name": "Campus", "groups": [entry]}]}
        after = {"profiles": [{"name": "Campus", "groups": [{
            **entry, "key_count": 1, "key_names": ["neighbor"],
            "key_client_limits": {"neighbor": entry["key_client_limits"]["neighbor"]},
        }]}]}
        with (
            patch("infrastructure.views.profile_request", return_value=before) as discover,
            patch("infrastructure.views.fortigate_access") as access,
            patch("infrastructure.views.remove_key_from_group") as remove,
        ):
            access.return_value.__enter__.return_value = ("fixture", None)
            response = self.client.post(self.url, {"policy": policy.pk})
            self.assertNotContains(response, "Remove key")
            RemoteGroupApply.objects.create(group=group, snapshot=snapshot, rule_revision=rule.revision,
                                            operator=self.admin, added=0, removed=1, kept=0)
            response = self.client.post(self.url, {"policy": policy.pk})
            self.assertContains(response, "Remove key")
            approval = response.context["policy_preview"][0].management_approval

            run, _ = queue_sync(self.admin, connection.source)
            SyncRun.objects.filter(pk=run.pk).update(status=SyncRun.Status.FAILED)
            self.assertNotContains(self.client.post(self.url, {"policy": policy.pk}), "Remove key")
            self.assertContains(self.client.post(self.url, {"management_approval": approval}), "proposal changed")
            remove.assert_not_called()

            queue_sync(self.admin, connection.source)
            self.assertTrue(process_one(MockWorkspace(), source=connection.source))
            fresh = latest_success(connection.source)
            RemoteGroupApply.objects.create(group=group, snapshot=fresh, rule_revision=rule.revision,
                                            operator=self.admin, added=0, removed=0, kept=0)
            response = self.client.post(self.url, {"policy": policy.pk})
            approval = response.context["policy_preview"][0].management_approval
            discover.side_effect = [before, after, after, after]
            self.assertRedirects(self.client.post(self.url, {"management_approval": approval}), self.url)
            remove.assert_called_once()
            self.assertEqual(remove.call_args.args[-2:], ("Remote", "old-key"))
            self.assertFalse(FortiGateKeyPlacement.objects.filter(pk=placement.pk).exists())
            self.assertEqual(FortiGateKeyRemoval.objects.get().remote_key, key)
            self.assertNotContains(self.client.post(self.url, {"policy": policy.pk}), "Remove key")

    def test_managed_key_replacement_requires_current_revision_and_marker_readback(self):
        from unittest.mock import patch

        from accounts.models import SmtpSettings
        from credentials.models import PskDeliverySettings, PskRegeneration, PskReplacementEmail
        from .models import FortiGateKeyPlacement, FortiGateKeyReplacement

        group = LocalGroup.objects.create(name="Lab rotation")
        identity = LocalIdentity.objects.create(username="rotation", display_name="Rotation", email="rotation@example.test")
        group.identities.add(identity)
        key = LocalPsk.objects.create(identity=identity, ciphertext=b"fixture", key_fingerprint="fixture", revision=2)
        policy = self.policy("Lab rotation", priority=10, vlan=210, local_group=group)
        entry = key_entry_name(self.target.pk, identity.pk, identity.username)
        placement = FortiGateKeyPlacement.objects.create(
            target=self.target, policy=policy, origin=self.target.origin, vdom=self.target.vdom,
            profile=self.target.profile, group="Lab", entry=entry, vlan=210,
            local_key=key, recorded_by=self.admin, deployed_revision=1,
        )
        PskDeliverySettings.objects.create(pk=1, enabled=True)
        SmtpSettings.objects.create(pk=1, host="smtp.example.test", sender="wifi@example.test")
        batch = PskRegeneration.objects.create(kind="local", plan={}, created_by=self.admin)
        intent = PskReplacementEmail.objects.create(
            regeneration=batch, local_key=key, revision=3, recipient=identity.email, required_placements=[placement.pk],
        )
        live_group = {
            "name": "Lab", "vlan": 210, "key_names": [entry, "neighbor"], "key_count": 2,
            "key_client_limits": {name: {"mode": "default", "maximum": 256} for name in (entry, "neighbor")},
        }
        before = {"profiles": [{"name": "Campus", "groups": [live_group]}]}
        after = {"profiles": [{"name": "Campus", "groups": [{**live_group, "key_revisions": {entry: 3}}]}]}
        with (
            patch("infrastructure.views.profile_request", return_value=before) as discover,
            patch("infrastructure.views.fortigate_access") as access,
            patch("infrastructure.views.psk.reveal", return_value="fixture-psk"),
            patch("infrastructure.views.replace_key_passphrase") as write,
        ):
            access.return_value.__enter__.return_value = ("token", None)
            preview = self.client.post(self.url, {"policy": policy.pk})
            self.assertContains(preview, "Replace key")
            old = preview.context["policy_preview"][0].management_approval
            key.revision = 3
            key.save(update_fields=["revision"])
            self.assertContains(self.client.post(self.url, {"management_approval": old}), "proposal changed")
            write.assert_not_called()
            intent.refresh_from_db()
            self.assertIsNone(intent.confirmed_placement)

            preview = self.client.post(self.url, {"policy": policy.pk})
            approval = preview.context["policy_preview"][0].management_approval
            discover.side_effect = [before, after, after, after]
            self.assertRedirects(self.client.post(self.url, {"management_approval": approval}), self.url)
            write.assert_called_once()
            self.assertEqual(write.call_args.args[-3:], (entry, "fixture-psk", 3))
            placement.refresh_from_db()
            self.assertEqual(placement.deployed_revision, 3)
            self.assertEqual(FortiGateKeyReplacement.objects.get().revision, 3)
            intent.refresh_from_db()
            self.assertEqual(intent.confirmed_placement, placement)
            self.assertNotContains(self.client.post(self.url, {"policy": policy.pk}), "Replace key")

    def test_large_removal_requires_exact_batch_approval(self):
        from unittest.mock import patch

        from accounts.models import SmtpSettings
        from credentials.models import RemotePsk
        from directory.models import RemoteGroupApply, RemoteGroupRule

        from .models import FortiGateKeyPlacement, FortiGateKeyRemoval, FortiGateRemovalAlert, FortiGateRemovalThreshold

        SmtpSettings.objects.create(
            pk=1, enabled=True, host="smtp.example.test", sender="taco@example.test",
            recipients=["admin@example.test"], base_url="https://taco.example.test",
        )

        connection = DirectoryConnection.objects.create(name="Workspace")
        queue_sync(self.admin, connection.source)
        self.assertTrue(process_one(MockWorkspace(), source=connection.source))
        group = RemoteUserGroup.objects.create(name="Remote Wi-Fi", connection=connection)
        rule = RemoteGroupRule.objects.create(group=group, source_group_id="wifi")
        RemoteGroupApply.objects.create(
            group=group, snapshot=latest_success(connection.source), rule_revision=rule.revision,
            operator=self.admin, added=0, removed=2, kept=0,
        )
        policy = self.policy("Remote policy", priority=10, vlan=210, remote_group=group)
        scope = dict(target=self.target, origin=self.target.origin, vdom=self.target.vdom, profile=self.target.profile)
        threshold = FortiGateRemovalThreshold.objects.create(**scope, max_removals=2, max_percent=100)
        names = ["old-a", "old-b", "neighbor"]
        for user, entry in zip(("alex", "casey"), names):
            key = RemotePsk.objects.create(connection=connection, external_id=user, key_fingerprint="fixture")
            FortiGateKeyPlacement.objects.create(
                **scope, policy=policy, vlan=210, group="Remote", entry=entry, remote_key=key, recorded_by=self.admin,
            )
        before_group = {"name": "Remote", "vlan": 210, "key_count": 3, "key_names": names}
        before = {"profiles": [{"name": "Campus", "groups": [before_group]}]}
        after = {"profiles": [{"name": "Campus", "groups": [{**before_group, "key_count": 1, "key_names": ["neighbor"]}]}]}
        with (
            patch("infrastructure.views.profile_request", return_value=before) as discover,
            patch("infrastructure.views.fortigate_access") as access,
            patch("infrastructure.views.remove_keys_from_profile") as batch,
            patch("infrastructure.views.remove_key_from_group") as individual,
        ):
            access.return_value.__enter__.return_value = ("token", None)
            response = self.client.post(self.url, {"policy": policy.pk})
            self.assertIsNone(response.context["large_removal_approval"])
            ordinary = response.context["policy_preview"][0].management_approval
            settings_url = reverse("fortigate_removal_threshold", args=[self.target.pk])
            profile_url = reverse("fortigate_profile", args=[self.target.pk])
            self.assertNotContains(response, settings_url)
            self.assertContains(self.client.get(profile_url), settings_url)
            settings = self.client.get(settings_url).context["form"]
            self.assertRedirects(self.client.post(settings_url, {
                "profile_scope": settings.initial["profile_scope"], "max_removals": 1, "max_percent": 100,
            }), profile_url)
            response = self.client.post(self.url, {"policy": policy.pk})
            held = response.context["large_removal_approval"]
            self.assertContains(response, "Large removal plan held")
            self.assertEqual(FortiGateRemovalAlert.objects.get().removal_count, 2)
            self.assertIsNotNone(FortiGateRemovalAlert.objects.get().next_attempt_at)
            self.assertNotContains(response, "Remove key</button>")
            self.assertContains(self.client.post(self.url, {"management_approval": ordinary}), "exceed a profile threshold")
            individual.assert_not_called()

            limits = {"profile_scope": settings.initial["profile_scope"], "max_removals": 0, "max_percent": 0}
            self.assertRedirects(self.client.post(settings_url, {**limits, "unlimited": "on"}), profile_url)
            unlimited = self.client.get(settings_url).context["form"].initial
            self.assertTrue(unlimited["unlimited"])
            self.assertEqual((unlimited["max_removals"], unlimited["max_percent"]), (0, 0))
            response = self.client.get(self.url)
            self.assertIsNone(response.context["large_removal_approval"])
            self.assertIsNone(FortiGateRemovalAlert.objects.get().next_attempt_at)
            self.assertTrue(all(change.management_approval for change in response.context["policy_preview"]))
            self.assertContains(self.client.post(self.url, {"large_removal_approval": held}), "changed or expired")
            batch.assert_not_called()
            self.assertRedirects(self.client.post(settings_url, limits), profile_url)
            self.assertTrue(self.client.get(self.url).context["large_removal_approval"])

            threshold.refresh_from_db()
            threshold.max_removals, threshold.max_percent = 2, 99
            threshold.save()
            response = self.client.post(self.url, {"large_removal_approval": held})
            self.assertContains(response, "changed or expired")
            batch.assert_not_called()

            fresh = self.client.post(self.url, {"policy": policy.pk}).context["large_removal_approval"]
            self.assertTrue(fresh)
            run, _ = queue_sync(self.admin, connection.source)
            SyncRun.objects.filter(pk=run.pk).update(status=SyncRun.Status.FAILED)
            self.assertIsNone(self.client.post(self.url, {"policy": policy.pk}).context["large_removal_approval"])
            self.assertContains(self.client.post(self.url, {"large_removal_approval": fresh}), "changed or expired")
            batch.assert_not_called()

            queue_sync(self.admin, connection.source)
            self.assertTrue(process_one(MockWorkspace(), source=connection.source))
            RemoteGroupApply.objects.create(
                group=group, snapshot=latest_success(connection.source), rule_revision=rule.revision,
                operator=self.admin, added=0, removed=0, kept=0,
            )
            fresh = self.client.post(self.url, {"policy": policy.pk}).context["large_removal_approval"]
            discover.side_effect = [before, after, after, after]
            self.assertRedirects(self.client.post(self.url, {"large_removal_approval": fresh}), self.url)
            self.assertEqual(batch.call_args.args[-1], [("Remote", "old-a"), ("Remote", "old-b")])
            self.assertEqual(FortiGateKeyRemoval.objects.count(), 2)
            self.assertIsNone(FortiGateRemovalAlert.objects.get().next_attempt_at)
            self.assertContains(self.client.post(self.url, {"large_removal_approval": fresh}), "changed or expired")
            batch.assert_called_once()
