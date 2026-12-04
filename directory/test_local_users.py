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
            self.assertRedirects(response, reverse("user_groups"))
        response = self.client.post(remote_new, {"name": "guests", "connection": staff.pk})
        self.assertContains(response, "already exists for this source")

        group = RemoteUserGroup.objects.get(connection=staff)
        response = self.client.post(reverse("remote_group_edit", args=[group.pk]), {
            "name": "Staff", "connection": other.pk,
        })
        self.assertRedirects(response, reverse("user_groups"))
        group.refresh_from_db()
        self.assertEqual(group.connection, staff)
        self.assertContains(self.client.get(reverse("user_groups")), "Mapping not configured")
        self.assertNotContains(self.client.get(reverse("local_user_new")), "Staff")
