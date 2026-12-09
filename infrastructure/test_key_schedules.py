from base64 import b64decode
from copy import deepcopy
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from credentials.forms import KeyConstraintsForm
from credentials.models import LocalPsk, RemotePsk
from directory.models import DirectoryConnection, LocalGroup, LocalIdentity, SyncRun
from directory.providers import MockWorkspace
from directory.sync import save_snapshot

from . import automatic, fortigate, ownership
from .eligibility import evaluate_policies
from .models import DeploymentPolicy, FortiGate
from .provisioning import KeyAddition, effective_schedule, key_entry_name


class FortiGateScheduleAdapterTests(SimpleTestCase):
    def test_reads_supported_schedule_resources_and_rejects_partial_results(self):
        common = {"status": "success"}
        recurring = {**common, "results": [{"name": "always"}, {"name": "School Hours"}]}
        onetime = {**common, "results": [{"name": "Open House"}]}
        group = {**common, "results": [{"name": "Guest calendar"}]}
        with patch("infrastructure.fortigate.request_mpsk_json", side_effect=[recurring, onetime, group]) as request:
            self.assertEqual(
                fortigate.discover_schedules("https://example.test", "school", "fixture"),
                {"School Hours": "Recurring", "Open House": "One-time", "Guest calendar": "Schedule group"},
            )
            self.assertEqual([call.args[4] for call in request.call_args_list], [
                "/api/v2/cmdb/firewall.schedule/recurring", "/api/v2/cmdb/firewall.schedule/onetime",
                "/api/v2/cmdb/firewall.schedule/group",
            ])
        with patch("infrastructure.fortigate.request_mpsk_json", side_effect=[recurring, {**onetime, "limit_reached": True}]):
            with self.assertRaisesMessage(fortigate.DiscoveryError, "incomplete"):
                fortigate.discover_schedules("https://example.test", "school", "fixture")

    def test_payload_and_read_back_keep_the_schedule_and_omit_key_material(self):
        args = ("https://example.test", "root", "fixture", None, "Pilot")
        addition = KeyAddition("Guests", "guest-key", 217, True, psk_schedule="School Hours")
        with patch("infrastructure.fortigate.request_mpsk_json", return_value={"status": "success"}) as request:
            fortigate.create_group_with_key(*args, addition, "dummy-passphrase")
            body = request.call_args.kwargs["data"]
            self.assertEqual(body["mpsk-key"][0]["mpsk-schedules"], [{"name": "School Hours"}])
            inventory = fortigate.summarize_profiles({
                "status": "success", "results": [{"name": "Pilot", "mpsk-group": [body]}],
            }, include_key_names=True)
            group = inventory["profiles"][0]["groups"][0]
            self.assertEqual(group["key_schedules"], {"guest-key": ["School Hours"]})
            self.assertNotIn("dummy-passphrase", str(inventory))

            fortigate.add_key_to_group(*args, "Guests", "another-key", "dummy-passphrase", "default", None, "School Hours")
            script = b64decode(request.call_args.kwargs["data"]["file_content"]).decode()
            self.assertIn('set mpsk-schedules "School Hours"', script)
            fortigate.update_key_client_limit(*args, "Guests", "guest-key", "default", None, schedule="")
            script = b64decode(request.call_args.kwargs["data"]["file_content"]).decode()
            self.assertIn("unset mpsk-schedules", script)
            self.assertNotIn("passphrase", script)


class WiFiScheduleWorkflowTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.operator = get_user_model().objects.create_superuser("schedule-admin")
        cls.target = FortiGate.objects.create(
            name="Fixture", origin="https://example.test", vdom="school", profile="Pilot",
            inventory={"profiles": [{"name": "Pilot", "groups": []}]},
        )
        cls.group = LocalGroup.objects.create(name="Guests")
        cls.identity = LocalIdentity.objects.create(username="guest", display_name="Guest")
        cls.identity.groups.add(cls.group)
        cls.key = LocalPsk.objects.create(identity=cls.identity, ciphertext=b"fixture", key_fingerprint="fixture")
        cls.policy = DeploymentPolicy.objects.create(
            **ownership.scope(cls.target), name="Guests", local_group=cls.group, vlan=217,
            group_limit=50, max_profile_groups=10, max_profile_keys=100,
        )
        cls.placement = ownership.record(
            cls.target, cls.key, "Lab", key_entry_name(cls.target.pk, cls.identity.pk, cls.identity.username), 217,
            cls.operator, policy=cls.policy, deployed_revision=cls.key.revision,
        )

    def setUp(self):
        self.client.force_login(self.operator)
        self.scan_url = reverse("fortigate_key_schedules", args=[self.target.pk])
        self.preview_url = reverse("fortigate_sync_preview", args=[self.target.pk])

    def scan(self, names):
        with patch("infrastructure.key_schedules.read_schedules", return_value=names):
            self.assertRedirects(self.client.post(self.scan_url), self.scan_url)

    def inventory(self, schedule=None):
        entry = self.placement.entry
        group = {
            "name": "Lab", "vlan": 217, "key_names": [entry, "neighbor"], "key_count": 2,
            "key_client_limits": {name: {"mode": "default", "maximum": 256} for name in (entry, "neighbor")},
            "key_schedules": {"neighbor": ["Another schedule"]},
        }
        if schedule:
            group["key_schedules"][entry] = [schedule]
        return {"profiles": [{"name": "Pilot", "groups": [group]}]}

    def test_refresh_preserves_last_good_scan_and_policy_and_user_options(self):
        self.scan({"School Hours": "Recurring"})
        with patch("infrastructure.key_schedules.read_schedules", side_effect=fortigate.DiscoveryError("Permission denied.")):
            self.assertContains(self.client.post(self.scan_url, follow=True), "Schedule scan failed")
        self.target.refresh_from_db()
        self.assertEqual(self.target.schedule_inventory, {"School Hours": "Recurring"})
        self.scan({"School Hours": "Recurring", "Open House": "One-time"})
        policy_url = reverse("deployment_policy_edit", args=[self.target.pk, self.policy.pk])
        with patch("infrastructure.views.profile_request", return_value=self.inventory()):
            form = self.client.get(policy_url).context["form"]
            data = {
                "target_context": form.initial["target_context"], "name": self.policy.name, "user_group": f"local:{self.group.pk}",
                "priority": 100, "vlan": 217, "group_limit": 50, "group_headroom": 0,
                "max_profile_groups": 10, "max_profile_keys": 100, "psk_schedule": "School Hours",
            }
            self.assertRedirects(self.client.post(policy_url, data), reverse("fortigate_policies", args=[self.target.pk]))
        self.policy.refresh_from_db()
        self.assertEqual(effective_schedule(self.policy, self.key), "School Hours")
        edit_url = reverse("local_user_edit", args=[self.identity.pk])
        data = {"action": "constraints", "constraints-client_limit_mode": "inherit"}
        for revision, choice, expected in ((0, "schedule:Open House", "Open House"), (1, "always", ""), (2, "inherit", None)):
            response = self.client.post(edit_url, {
                **data, "constraints-revision": revision, "constraints-schedule": choice,
            })
            self.assertRedirects(response, f"{edit_url}#wifi-psk")
            self.key.refresh_from_db()
            self.assertEqual(self.key.psk_schedule, expected)
        self.assertEqual(effective_schedule(self.policy, self.key), "School Hours")
        self.assertTrue(KeyConstraintsForm(self.key, {"revision": 3, "client_limit_mode": "inherit", "schedule": "schedule:Unknown"}).errors)

    def test_schedule_change_reviews_read_back_and_rejects_live_deleted_schedule(self):
        self.scan({"School Hours": "Recurring"})
        self.policy.psk_schedule = "School Hours"
        self.policy.save()
        before, after = self.inventory(), self.inventory("School Hours")
        with (
            patch("infrastructure.views.profile_request", return_value=before) as discover,
            patch("infrastructure.views.fortigate_access") as access,
            patch("infrastructure.views.update_key_client_limit") as update,
            patch("infrastructure.key_schedules.read_schedules", return_value={}) as schedules,
        ):
            access.return_value.__enter__.return_value = ("fixture", None)
            preview = self.client.post(self.preview_url, {"policy": self.policy.pk})
            self.assertContains(preview, "Apply key settings")
            approval = {"management_approval": preview.context["policy_preview"][0].management_approval}
            self.assertContains(self.client.post(self.preview_url, approval), "no longer reports")
            update.assert_not_called()
            schedules.return_value = {"School Hours": "Recurring"}
            discover.side_effect = [before, after]
            self.assertRedirects(self.client.post(self.preview_url, approval), self.preview_url, fetch_redirect_response=False)
            self.assertEqual(update.call_args.kwargs["schedule"], "School Hours")

        altered = deepcopy(after)
        altered["profiles"][0]["groups"][0]["key_schedules"]["neighbor"] = ["Unapproved change"]
        proposal = {"entry": self.placement.entry, "group": "Lab", "mode": "default", "maximum": None, "schedule": "School Hours"}
        with self.assertRaisesMessage(ownership.ProvisioningCheckError, "exact proposed change"):
            ownership.verify_limit_change(self.target, before, altered, proposal)

    def test_remote_user_can_save_an_explicit_always_override(self):
        source = DirectoryConnection.objects.create(name="Sample")
        run = SyncRun.objects.create(source=source.source, status=SyncRun.Status.SUCCEEDED)
        save_snapshot(run, MockWorkspace().fetch_snapshot())
        identity = run.identities.get(external_id="alex")
        key = RemotePsk.objects.create(
            connection=source, external_id=identity.external_id, ciphertext=b"fixture", key_fingerprint="fixture",
            psk_schedule="School Hours",
        )
        url = reverse("edit_remote_psk", args=[identity.pk])
        self.assertRedirects(self.client.post(url, {
            "action": "constraints", "constraints-revision": 0,
            "constraints-client_limit_mode": "inherit", "constraints-schedule": "always",
        }), url)
        key.refresh_from_db()
        self.assertEqual(key.psk_schedule, "")
        self.assertEqual(key.constraints_revision, 1)

    def test_automatic_replacement_waits_when_a_schedule_change_needs_review(self):
        self.scan({"School Hours": "Recurring"})
        self.target.refresh_from_db()
        self.policy.psk_schedule = "School Hours"
        self.policy.save()
        self.key.revision = 2
        self.key.save(update_fields=["revision"])
        policies = [self.policy]
        eligibility = evaluate_policies(policies)
        _, edits = automatic.writable_changes(
            self.target, policies, eligibility, self.inventory(),
            remote_changes=False, managed_replacements=True, ready_groups=set(),
        )
        self.assertFalse(edits)
        _, edits = automatic.writable_changes(
            self.target, policies, eligibility, self.inventory("School Hours"),
            remote_changes=False, managed_replacements=True, ready_groups=set(),
        )
        self.assertEqual(edits[0][3], "replace")
