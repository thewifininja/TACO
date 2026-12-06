from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse

from .models import DirectoryConnection, LocalGroup, LocalIdentity, RemoteUserGroup


class LocalUserTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.operator = get_user_model().objects.create_user("operator", is_staff=True)

    def setUp(self):
        self.client.force_login(self.operator)

    def create_user(self, username, group=None):
        data = {"username": username, "display_name": username.title(), "enabled": "on"}
        if group:
            data["groups"] = [group.pk]
        response = self.client.post(reverse("local_user_new"), data)
        self.assertRedirects(response, reverse("local_users"))
        return LocalIdentity.objects.get(username=username)

    def test_manage_users_groups_and_eligibility(self):
        response = self.client.post(reverse("local_group_new"), {"name": "Wi-Fi"})
        self.assertRedirects(response, reverse("user_groups"))
        group = LocalGroup.objects.get()
        response = self.client.post(reverse("local_group_edit", args=[group.pk]), {"name": "Pilot"})
        self.assertRedirects(response, reverse("user_groups"))

        member = self.create_user("member", group)
        self.create_user("outsider")
        self.assertFalse(get_user_model().objects.filter(username="member").exists())
        self.assertContains(self.client.get(reverse("local_users")), "Pilot")

        response = self.client.post(reverse("local_preview"), {"group": group.pk})
        self.assertContains(response, "1 of 2 eligible")
        self.assertContains(response, "Missing direct group membership")
        self.assertContains(self.client.post(reverse("local_preview"), {}), "2 of 2 eligible")

        response = self.client.post(reverse("local_user_edit", args=[member.pk]), {
            "username": "member-renamed", "display_name": "Member", "groups": [group.pk],
        })
        self.assertRedirects(response, reverse("local_users"))
        member.refresh_from_db()
        self.assertEqual(member.username, "member-renamed")
        self.assertFalse(member.enabled)
        response = self.client.post(reverse("local_preview"), {"group": group.pk})
        self.assertContains(response, "0 of 2 eligible")
        self.assertContains(response, "Local user disabled")

        response = self.client.post(reverse("local_user_edit", args=[member.pk]), {
            "username": member.username, "display_name": member.display_name, "enabled": "on",
        })
        self.assertRedirects(response, reverse("local_users"))
        self.assertFalse(member.groups.exists())
        self.assertContains(self.client.post(reverse("local_preview"), {"group": group.pk}), "0 of 2 eligible")

    def test_rejects_duplicate_names_and_unknown_groups(self):
        self.create_user("Person")
        form = {"username": "person", "display_name": "Other person", "enabled": "on"}
        self.assertContains(
            self.client.post(reverse("local_user_new"), form),
            "A local user with this username already exists.",
        )
        LocalGroup.objects.create(name="Staff")
        self.assertContains(
            self.client.post(reverse("local_group_new"), {"name": "staff"}),
            "A group with this name already exists.",
        )
        form.update(username="other", groups=[999])
        self.assertContains(self.client.post(reverse("local_user_new"), form), "Select a valid choice")
        self.assertEqual(LocalIdentity.objects.count(), 1)
        self.assertEqual(LocalGroup.objects.count(), 1)

    def test_operator_permissions_and_csrf(self):
        anonymous = Client()
        self.assertEqual(anonymous.get(reverse("local_users")).status_code, 302)
        reader = get_user_model().objects.create_user("reader")
        self.client.force_login(reader)
        self.assertEqual(self.client.post(reverse("local_group_new"), {"name": "Staff"}).status_code, 403)
        self.assertEqual(self.client.get(reverse("local_preview")).status_code, 403)

        protected = Client(enforce_csrf_checks=True)
        protected.force_login(self.operator)
        self.assertEqual(protected.post(reverse("local_user_new"), {}).status_code, 403)

    def test_group_types_and_remote_source_boundary(self):
        picker = reverse("group_add")
        self.assertContains(self.client.get(picker), "Group type")
        self.assertRedirects(self.client.get(picker, {"group_type": "local"}), reverse("local_group_new"))
        remote_new = reverse("remote_group_new")
        self.assertRedirects(self.client.get(picker, {"group_type": "remote"}), remote_new)
        self.assertContains(self.client.get(remote_new), "Add a remote user source")

        staff = DirectoryConnection.objects.create(
            name="Staff directory", customer_id="Cstaff", subject="delegate@example.test",
        )
        other = DirectoryConnection.objects.create(
            name="Other directory", customer_id="Cother", subject="delegate@example.test",
        )
        LocalGroup.objects.create(name="Guests")
        for connection in (staff, other):
            response = self.client.post(remote_new, {"name": "Guests", "connection": connection.pk})
            group = RemoteUserGroup.objects.get(connection=connection)
            self.assertRedirects(response, reverse("remote_group_edit", args=[group.pk]) + "#membership")
        response = self.client.post(remote_new, {"name": "guests", "connection": staff.pk})
        self.assertContains(response, "already exists for this source")

        group = RemoteUserGroup.objects.get(connection=staff)
        response = self.client.post(reverse("remote_group_edit", args=[group.pk]), {
            "name": "Staff", "connection": other.pk,
        })
        edit_url = reverse("remote_group_edit", args=[group.pk])
        self.assertRedirects(response, edit_url)
        group.refresh_from_db()
        self.assertEqual(group.connection, staff)
        listing = self.client.get(reverse("user_groups"))
        self.assertContains(listing, "Mapping not configured")
        self.assertContains(listing, f'href="{edit_url}"', count=1)
        self.assertNotContains(listing, reverse("remote_group_membership", args=[group.pk]))
        self.assertNotContains(self.client.get(reverse("local_user_new")), "Staff")

    def test_filter_local_users_for_bulk_selection(self):
        group = LocalGroup.objects.create(name="Pilot")
        member = self.create_user("member", group)
        member.email = "Test.Person@example.test"
        member.save(update_fields=["email"])
        self.create_user("outsider")
        response = self.client.get(reverse("local_users"), {
            "search": "test.person", "group": group.pk, "status": "enabled",
        })
        self.assertEqual(response.context["identities"], [member])
        self.assertContains(response, "Select Member (member)")
        self.assertNotContains(response, "Select Outsider")
        self.assertNotContains(response, "Filter by Wi-Fi PSK")
        response = self.client.get(reverse("local_users"), {"search": "Pilot", "email": "present"})
        self.assertEqual(response.context["identities"], [member])
        self.assertContains(response, 'aria-label="Filter users (active)"')
        response = self.client.get(reverse("local_users"), {"group": "none", "status": "disabled"})
        self.assertContains(response, "No users match these filters.")

    def test_bulk_status_and_membership_only_change_reviewed_users(self):
        bulk = reverse("local_user_bulk_edit")
        group = LocalGroup.objects.create(name="Pilot")
        member = self.create_user("member", group)
        other = self.create_user("other")
        outsider = self.create_user("outsider")
        response = self.client.post(bulk, {"action": "review", "selected_ids": f"{member.pk},{other.pk}"})
        self.assertContains(response, "2 selected")
        self.assertNotContains(response, outsider.username)
        self.assertNotContains(response, "Generate Wi-Fi keys")
        token = response.context["selection"]
        self.assertRedirects(self.client.post(bulk, {"action": "disable", "selection": token}), reverse("local_users"))
        self.assertEqual(list(LocalIdentity.objects.filter(enabled=True)), [outsider])
        for action, expected in [("add_groups", [member.pk, other.pk]), ("remove_groups", [])]:
            response = self.client.post(bulk, {"action": action, "selection": token, "groups": [group.pk]})
            self.assertRedirects(response, reverse("local_users"))
            self.assertCountEqual(group.identities.values_list("pk", flat=True), expected)
        self.assertEqual(self.client.post(bulk, {"action": "generate", "selection": token}).status_code, 403)
        self.assertRedirects(
            self.client.post(bulk, {"action": "enable", "selection": token + "x"}), reverse("local_users"),
        )
        self.assertEqual(list(LocalIdentity.objects.filter(enabled=True)), [outsider])

    def test_user_group_filters_keep_local_and_remote_membership_types_distinct(self):
        source = DirectoryConnection.objects.create(
            name="Staff directory", customer_id="Cstaff", subject="delegate@example.test",
        )
        LocalGroup.objects.create(name="Guests")
        remote = RemoteUserGroup.objects.create(name="Guests", connection=source)
        response = self.client.get(reverse("user_groups"), {"search": "Guests", "membership": "unmapped"})
        self.assertEqual(response.context["local_groups"], [])
        self.assertEqual(response.context["remote_groups"], [remote])
        response = self.client.get(reverse("user_groups"), {"name": "Guests", "kind": "local"})
        self.assertEqual(len(response.context["local_groups"]), 1)
        self.assertEqual(response.context["remote_groups"], [])
