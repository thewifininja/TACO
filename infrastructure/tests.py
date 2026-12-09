import json
from unittest.mock import Mock, patch

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from .fortigate import DiscoveryError, create_profile, discover, fortigate_origin, summarize_profiles
from .placement import ExistingGroup, plan_placement


class FortiGateDiscoveryTests(SimpleTestCase):
    def test_read_only_discovery_discards_key_material(self):
        response = Mock(status_code=200)
        payload = {
            "status": "success", "version": "v7.example",
            "results": [{"name": "Campus", "mpsk-group": [
                {"name": "Staff", "vlan-type": "fixed-vlan", "vlan-id": 911,
                 "mpsk-key": [{"name": "existing-key", "passphrase": "sample-secret-value"}]},
                {"name": "Students", "vlan-type": "fixed-vlan", "vlan-id": 912},
            ]}],
        }
        response.iter_content.return_value = [json.dumps(payload).encode()]
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        with patch("infrastructure.fortigate.requests.Session") as session_factory:
            session = session_factory.return_value.__enter__.return_value
            session.get.return_value = response
            result = discover("https://firewall.example.test:8443", "root", "sample-token")
            session.get.assert_called_once()
            url, = session.get.call_args.args
            options = session.get.call_args.kwargs
            self.assertEqual(url, "https://firewall.example.test:8443/api/v2/cmdb/wireless-controller/mpsk-profile")
            self.assertTrue(options["verify"])
            self.assertFalse(options["allow_redirects"])
            self.assertEqual(options["headers"]["Authorization"], "Bearer sample-token")
        groups = result["profiles"][0]["groups"]
        self.assertEqual(groups[0], {"name": "Staff", "vlan": 911, "key_count": 1})
        self.assertIsNone(groups[1]["key_count"])
        self.assertNotIn("sample-secret-value", json.dumps(result))

    def test_create_group_with_key_posts_to_the_child_collection(self):
        from .fortigate import create_group_with_key
        from .provisioning import KeyAddition

        addition = KeyAddition(group="Lab-001", entry="test-key", vlan=210, create_group=True)
        with patch("infrastructure.fortigate.request_mpsk_json", return_value={"status": "success"}) as request:
            create_group_with_key("https://gate.example.test", "root", "token", None, "Lab Profile", addition, "test-psk")
        self.assertEqual(request.call_args.args[-1], "/api/v2/cmdb/wireless-controller/mpsk-profile/Lab%20Profile/mpsk-group")
        data = request.call_args.kwargs["data"]
        self.assertEqual(data["vlan-id"], 210)
        self.assertEqual(data["mpsk-key"][0]["name"], "test-key")
        self.assertNotIn("concurrent-client-limit-type", data["mpsk-key"][0])
        for mode, maximum in [("unlimited", None), ("specified", 3)]:
            with self.subTest(mode=mode):
                constrained = KeyAddition("Lab-001", "test-key", 210, True, mode, maximum)
                with patch("infrastructure.fortigate.request_mpsk_json", return_value={"status": "success"}) as request:
                    create_group_with_key(
                        "https://gate.example.test", "root", "token", None, "Lab Profile", constrained, "test-psk",
                    )
                key = request.call_args.kwargs["data"]["mpsk-key"][0]
                self.assertEqual(key["concurrent-client-limit-type"], mode)
                self.assertEqual(key.get("concurrent-clients"), maximum)

    def test_targeted_client_limit_script_contains_no_passphrase_or_other_entry(self):
        from base64 import b64decode

        from .fortigate import update_key_client_limit

        with patch("infrastructure.fortigate.request_mpsk_json", return_value={"status": "success"}) as request:
            update_key_client_limit("https://gate.example.test", "root", "token", None, "Campus", "Lab", "test-key", "specified", 2)
            with self.assertRaisesMessage(DiscoveryError, "cannot be used"):
                update_key_client_limit(
                    "https://gate.example.test", "root", "token", None, "Campus", "Lab", 'key"\nend', "specified", 2,
                )
        request.assert_called_once()
        path = request.call_args.args[-1]
        self.assertEqual(path, "/api/v2/monitor/system/config-script/upload")
        commands = b64decode(request.call_args.kwargs["data"]["file_content"]).decode()
        self.assertIn('edit "test-key"\nset concurrent-client-limit-type specified\nset concurrent-clients 2', commands)
        self.assertNotIn("passphrase", commands)

    def test_key_check_inventory_exposes_only_key_names(self):
        payload = {"status": "success", "results": [{
            "name": "Campus", "mpsk-group": [{
                "name": "Lab", "mpsk-key": [{"name": "existing-key", "passphrase": "example-secret"}],
            }],
        }]}
        summary = summarize_profiles(payload, include_key_names=True)
        self.assertEqual(summary["profiles"][0]["groups"][0]["key_names"], ["existing-key"])
        self.assertNotIn("example-secret", json.dumps(summary))

    def test_skip_certificate_validation_is_opt_in_for_get_and_post(self):
        from .fortigate import request_profiles

        with patch("infrastructure.fortigate.requests.Session") as session_factory:
            session = session_factory.return_value.__enter__.return_value
            for method, options in ((session.get, {}), (session.post, {"create": "Staff"})):
                response = method.return_value.__enter__.return_value
                response.status_code = 200
                response.iter_content.return_value = [b'{"status":"success"}']
                request_profiles("https://gate.example.test", "root", "fixture",
                                 skip_certificate_validation=True, **options)
                self.assertIs(method.call_args.kwargs["verify"], False)
                self.assertFalse(method.call_args.kwargs["allow_redirects"])

    def test_profile_creation_is_create_only(self):
        with patch("infrastructure.fortigate.request_profiles") as request:
            request.side_effect = [
                {"status": "success", "results": [{"name": "Campus"}]},
                {"status": "success"},
            ]
            with self.assertRaisesMessage(DiscoveryError, "already exists"):
                create_profile("https://gate.example.test", "root", "fixture", "Campus")
            self.assertEqual(request.call_count, 1)

        with patch("infrastructure.fortigate.request_profiles") as request:
            request.side_effect = [{"status": "success", "results": []}, {"status": "success"}]
            create_profile("https://gate.example.test", "root", "fixture", "Campus")
            self.assertEqual(request.call_args.kwargs, {"create": "Campus", "skip_certificate_validation": False})

    def test_rejects_partial_inventory_and_non_origin_urls(self):
        with self.assertRaisesMessage(DiscoveryError, "incomplete"):
            summarize_profiles({"status": "success", "matched_count": 2, "results": [{}]})
        for value in ("http://gate.example.test", "https://gate.example.test/private", "https://user@gate.example.test"):
            with self.assertRaises(DiscoveryError):
                fortigate_origin(value)


class PlacementTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.operator = get_user_model().objects.create_user("operator", is_staff=True)

    def test_six_thousand_keys_across_two_groups(self):
        result = plan_placement(
            [], approved_names=set(), vlan=912, requested=6000, prefix="TACO-Students",
            group_limit=4096, group_headroom=1096, max_profile_groups=512,
            max_profile_keys=10000, allow_create=True,
        )
        self.assertEqual([(group.name, group.add) for group in result.groups], [
            ("TACO-Students-001", 3000), ("TACO-Students-002", 3000),
        ])
        self.assertEqual(result.unplaced, 0)

    def test_placement_respects_ownership_vlan_and_aggregate_key_budget(self):
        groups = [
            ExistingGroup("Staff", 911, 60),
            ExistingGroup("Students", 912, 5),
            ExistingGroup("Reserved", 912, 8),
        ]
        result = plan_placement(
            groups, approved_names={"Staff", "Students"}, vlan=912, requested=50, prefix="TACO-Students",
            group_limit=30, group_headroom=5, max_profile_groups=5, max_profile_keys=100, allow_create=True,
        )
        self.assertEqual([(row.name, row.existing, row.add) for row in result.groups], [
            ("Students", 5, 20), ("TACO-Students-001", 0, 7),
        ])
        self.assertEqual(result.unplaced, 23)

    def test_ui_blocks_unknown_counts_and_places_with_confirmed_inventory(self):
        self.client.force_login(self.operator)
        url = reverse("placement_preview")
        fields = {
            "requested": 12, "vlan": 912, "group_limit": 10, "group_headroom": 0,
            "max_profile_groups": 2, "max_profile_keys": 15, "prefix": "TACO-Students",
            "allow_create": "on", "approved_groups": "Students",
        }
        for count in (None, 5):
            data = {
                "format": "taco-fortigate-inventory-v1",
                "profiles": [{"name": "Campus", "groups": [
                    {"name": "Students", "vlan": 912, "key_count": count},
                ]}],
            }
            response = self.client.post(url, {
                **fields, "inventory": SimpleUploadedFile("inventory.json", json.dumps(data).encode()),
            })
            if count is None:
                self.assertContains(response, "A group key count is unknown")
            else:
                self.assertContains(response, "2 keys could not be placed")
                self.assertContains(response, "TACO-Students-001")


class FortiGateOnboardingTests(TestCase):
    def setUp(self):
        from pathlib import Path
        from secrets import token_hex
        from tempfile import TemporaryDirectory

        path = TemporaryDirectory()
        self.addCleanup(path.cleanup)
        key_file = Path(path.name, "fortigate_key")
        key_file.write_text(token_hex(32), encoding="ascii")
        self.enterContext(self.settings(FORTIGATE_KEY_FILE=key_file))
        admin = get_user_model().objects.create_user("admin", is_staff=True, is_superuser=True)
        self.client.force_login(admin)

    def test_fortigate_list_combines_search_and_column_filters(self):
        from .models import FortiGate

        campus = FortiGate.objects.create(
            name="Campus", origin="https://campus.example.test", vdom="guest",
            profile="Visitors", encrypted_token=b"fixture",
        )
        FortiGate.objects.create(
            name="Library", origin="https://library.example.test", vdom="root",
            profile="Visitors", encrypted_token=b"fixture",
        )
        response = self.client.get(reverse("infrastructure"), {"search": "Visitors", "vdom": "guest"})
        self.assertEqual(response.context["targets"], [campus])
        self.assertContains(response, 'aria-label="Filter by VDOM (active)"')

    def save_connection(self):
        from .models import FortiGate

        response = self.client.post(reverse("fortigate_new"), {
            "name": "Campus Gate", "origin": "192.0.2.1:8443", "vdom": "school",
            "token": "example-token",
        })
        target = FortiGate.objects.get()
        self.assertRedirects(response, reverse("fortigate_profile", args=[target.pk]))
        self.assertEqual(target.origin, "https://192.0.2.1:8443")
        self.assertNotIn(b"example-token", bytes(target.encrypted_token))
        return target

    def test_scan_select_and_plan_without_typing_profile_name(self):
        target = self.save_connection()
        url = reverse("fortigate_profile", args=[target.pk])
        self.assertNotContains(self.client.get(url), "example-token")
        self.assertContains(self.client.post(url, {"action": "select", "profile": "Wrong"}),
                            "Select a profile from the latest scan")
        inventory = {"profiles": [{"name": "Campus", "groups": [
            {"name": "Students", "vlan": 912, "key_count": 7},
        ]}]}
        with (
            patch("infrastructure.profile.discover", return_value=inventory) as discover_mock,
            patch("infrastructure.key_schedules.read_schedules", return_value={"School hours": "Recurring"}),
        ):
            self.assertRedirects(self.client.post(url, {"action": "scan"}), url)
            discover_mock.assert_called_once_with(
                "https://192.0.2.1:8443", "school", "example-token", None, skip_certificate_validation=False,
            )

        target.refresh_from_db()
        self.assertEqual(target.schedule_inventory, {"School hours": "Recurring"})
        self.assertIsNotNone(target.schedules_scanned_at)
        placement = reverse("fortigate_placement", args=[target.pk])
        policies = reverse("fortigate_policies", args=[target.pk])
        self.assertRedirects(self.client.post(url, {"action": "select", "profile": "Campus"}), policies)
        response = self.client.get(placement)
        self.assertContains(response, "Students")
        self.assertNotContains(response, 'name="inventory"')
        response = self.client.post(placement, {
            "requested": 2, "vlan": 912, "group_limit": 10, "group_headroom": 0,
            "max_profile_groups": 2, "max_profile_keys": 20, "approved_groups": ["Students"],
        })
        self.assertContains(response, "Use existing group")

    def test_create_requires_confirmation_and_tracks_success(self):
        from .models import FortiGateProfileCreation

        target = self.save_connection()
        url = reverse("fortigate_profile", args=[target.pk])
        with patch("infrastructure.profile.create_profile") as create:
            response = self.client.post(url, {"action": "create", "name": "TACO-Staff"})
            self.assertContains(response, "This field is required.")
            create.assert_not_called()
            self.assertRedirects(self.client.post(url, {
                "action": "create", "name": "TACO-Staff", "confirm": "on",
            }), url)
            create.assert_called_once_with(
                "https://192.0.2.1:8443", "school", "example-token", "TACO-Staff", None,
                skip_certificate_validation=False,
            )
        self.assertEqual(FortiGateProfileCreation.objects.get().profile, "TACO-Staff")

    def test_connection_changes_clear_inventory_and_address_needs_new_token(self):
        target = self.save_connection()
        target.profile = "Campus"
        target.inventory = {"profiles": [{"name": "Campus", "groups": []}]}
        target.save()
        endpoint = reverse("fortigate_connection", args=[target.pk])
        self.assertContains(self.client.post(endpoint, {
            "name": target.name, "origin": "https://new.example.test", "vdom": target.vdom,
        }), "Enter a token for the new management address.")
        response = self.client.post(endpoint, {
            "name": target.name, "origin": target.origin, "vdom": "other",
        })
        self.assertRedirects(response, reverse("fortigate_profile", args=[target.pk]))
        target.refresh_from_db()
        self.assertEqual(target.profile, "")
        self.assertEqual(target.inventory, {})


    def test_tls_setting_is_saved_for_the_target_and_passed_to_scan(self):
        target = self.save_connection()
        self.assertFalse(target.skip_certificate_validation)
        connection = reverse("fortigate_connection", args=[target.pk])
        profile = reverse("fortigate_profile", args=[target.pk])
        response = self.client.post(connection, {
            "name": target.name, "origin": target.origin, "vdom": target.vdom,
            "skip_certificate_validation": "on",
        })
        self.assertRedirects(response, profile)
        self.assertContains(self.client.get(profile), "Certificate validation is off")
        with patch("infrastructure.profile.discover", return_value={"profiles": []}) as scan:
            self.assertRedirects(self.client.post(profile, {"action": "scan"}), profile)
            self.assertTrue(scan.call_args.kwargs["skip_certificate_validation"])

    def test_saved_deployment_policy_reopens_and_prefills_capacity_preview(self):
        from directory.models import LocalGroup

        from .models import DeploymentPolicy

        target = self.save_connection()
        target.profile = "Campus"
        target.inventory = {"profiles": [{"name": "Campus", "groups": [
            {"name": "Students", "vlan": 912, "key_count": 12},
            {"name": "Staff", "vlan": 911, "key_count": 25},
        ]}]}
        target.save()
        self.enterContext(patch("infrastructure.views.profile_request", side_effect=lambda selected: selected.inventory))
        students = LocalGroup.objects.create(name="Students")
        url = reverse("deployment_policy_new", args=[target.pk])
        new_page = self.client.get(url)
        self.assertTrue(new_page.context["form"].show_advanced())
        context = new_page.context["form"].initial["target_context"]
        data = {
            "name": "Student access", "user_group": f"local:{students.pk}", "vlan": 912, "priority": 10,
            "target_context": context, "group_limit": 4096, "group_headroom": 96,
            "max_profile_groups": 20, "max_profile_keys": 10000,
            "allow_create": "on", "prefix": "TACO-Students", "approved_groups": ["Students"],
        }
        response = self.client.post(url, {**data, "approved_groups": ["Staff"]})
        self.assertContains(response, "Choose groups on the policy VLAN.")
        self.assertTrue(response.context["form"].show_advanced())
        self.assertFalse(DeploymentPolicy.objects.exists())

        response = self.client.post(url, data)
        policy = DeploymentPolicy.objects.get()
        preview_url = f"{reverse('fortigate_placement', args=[target.pk])}?policy={policy.pk}"
        policies_url = reverse("fortigate_policies", args=[target.pk])
        self.assertRedirects(response, policies_url)
        preview = self.client.get(preview_url)
        self.assertContains(preview, "Student access")
        self.assertEqual(preview.context["form"].initial["group_limit"], 4096)
        self.assertNotIn("requested", preview.context["form"].initial)

        edit_url = reverse("deployment_policy_edit", args=[target.pk, policy.pk])
        self.assertFalse(self.client.get(edit_url).context["form"].show_advanced())
        invalid = self.client.post(edit_url, {**data, "group_limit": 0})
        self.assertTrue(invalid.context["form"].show_advanced())
        self.assertRedirects(self.client.post(edit_url, {**data, "group_limit": 3500}), policies_url)
        policy.refresh_from_db()
        self.assertEqual(policy.group_limit, 3500)
        self.assertEqual(policy.client_limit_mode, "default")
        self.assertIsNone(policy.max_key_clients)
        self.assertContains(
            self.client.post(edit_url, {**data, "client_limit_mode": "specified"}),
            "Enter the maximum number of clients for each key.",
        )
        self.assertRedirects(
            self.client.post(edit_url, {**data, "client_limit_mode": "specified", "max_key_clients": 3}), policies_url,
        )
        policy.refresh_from_db()
        self.assertEqual((policy.client_limit_mode, policy.max_key_clients), ("specified", 3))
        self.assertRedirects(self.client.post(edit_url, data), policies_url)
        policy.refresh_from_db()
        self.assertEqual((policy.client_limit_mode, policy.max_key_clients), ("specified", 3))
        self.assertRedirects(
            self.client.post(edit_url, {**data, "client_limit_mode": "unlimited", "max_key_clients": 3}), policies_url,
        )
        policy.refresh_from_db()
        self.assertEqual((policy.client_limit_mode, policy.max_key_clients), ("unlimited", None))

        target.inventory["profiles"][0]["groups"] = []
        target.save(update_fields=["inventory"])
        self.assertContains(self.client.get(preview_url), "The scan no longer includes Students")
        self.assertEqual(DeploymentPolicy.objects.get().approved_groups, ["Students"])

        target.inventory["profiles"].append({"name": "Other", "groups": []})
        target.profile = "Other"
        target.save(update_fields=["profile", "inventory"])
        self.assertContains(self.client.post(url, {**data, "approved_groups": []}), "selected FortiGate profile changed")
        self.assertEqual(DeploymentPolicy.objects.count(), 1)
        self.assertEqual(self.client.get(preview_url).status_code, 404)

    def test_policy_choices_use_live_groups_and_save_rechecks_that_they_still_exist(self):
        from directory.models import DirectoryConnection, LocalGroup, RemoteUserGroup

        from .models import DeploymentPolicy

        target = self.save_connection()
        target.profile = "Campus"
        target.inventory = {"profiles": [{"name": "Campus", "groups": [
            {"name": "Deleted-001", "vlan": 210, "key_count": 1},
        ]}]}
        target.save()
        local_group = LocalGroup.objects.create(name="Guests")
        url = reverse("deployment_policy_new", args=[target.pk])
        live = {"profiles": [{"name": "Campus", "groups": [
            {"name": "Present-001", "vlan": 210, "key_count": 1},
        ]}]}
        with patch("infrastructure.views.profile_request", return_value=live) as discover:
            form = self.client.get(url)
            self.assertContains(form, "Present-001")
            self.assertNotContains(form, "Deleted-001")
            discover.assert_called_once_with(target)
            fields = {
                "name": "Guest access", "user_group": f"local:{local_group.pk}", "priority": 10, "vlan": 210,
                "target_context": form.context["form"].initial["target_context"], "group_limit": 100,
                "group_headroom": 0, "max_profile_groups": 10, "max_profile_keys": 500,
                "approved_groups": ["Present-001"],
            }
            live["profiles"][0]["groups"] = []
            missing = self.client.post(url, fields)
            self.assertContains(missing, "Present-001 is no longer available")
            self.assertFalse(DeploymentPolicy.objects.exists())

            discover.side_effect = DiscoveryError("Could not reach FortiGate.")
            offline = self.client.post(url, {**fields, "approved_groups": []})
            self.assertContains(offline, "TACO needs live FortiGate inventory to save this policy")
            self.assertNotContains(offline, "Deleted-001")
            self.assertFalse(DeploymentPolicy.objects.exists())
            discover.side_effect = None
            approved = {**fields, "approved_groups": [], "allow_create": "on", "prefix": "Guests",
                        "auto_provision_local": "on", "deliver_new_remote_keys": "on"}
            response = self.client.post(url, approved)
            self.assertRedirects(response, reverse("fortigate_policies", args=[target.pk]))
            remote = RemoteUserGroup.objects.create(name="Remote guests", connection=DirectoryConnection.objects.create(name="Sample"))
            response = self.client.post(url, {**approved, "name": "Remote access", "user_group": f"remote:{remote.pk}"})
            self.assertRedirects(response, reverse("fortigate_policies", args=[target.pk]))
        policy = DeploymentPolicy.objects.get(local_group=local_group)
        self.assertTrue(policy.allow_create)
        self.assertTrue(policy.auto_provision_local)
        self.assertFalse(policy.deliver_new_remote_keys)
        self.assertEqual(policy.approved_groups, [])
        remote_policy = DeploymentPolicy.objects.get(remote_group=remote)
        self.assertTrue(remote_policy.deliver_new_remote_keys)
        self.assertFalse(remote_policy.auto_provision_local)
