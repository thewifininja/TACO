from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.test import Client, TestCase
from django.urls import reverse

from .models import KeyAccess, OperatorActivity


class AdministratorCreationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        users = get_user_model()
        cls.admin = users.objects.create_superuser("first-admin")
        cls.staff = users.objects.create_user("general-operator", is_staff=True)
        cls.scoped = users.objects.create_user("scoped-operator", is_staff=True)
        KeyAccess.objects.create(operator=cls.scoped, reveal_local=True)

    def setUp(self):
        self.url = reverse("operator_admin_new")
        password = "Dummy additional administrator 62!"
        self.account = {"username": "second-admin", "password1": password, "password2": password}

    def test_new_administrator_can_sign_in_and_is_listed(self):
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(self.url), "Add system administrator")
        self.assertRedirects(self.client.post(self.url, self.account), reverse("operators"))
        created = get_user_model().objects.get(username=self.account["username"])
        self.assertTrue(created.is_active and created.is_staff and created.is_superuser)
        self.assertFalse(KeyAccess.objects.filter(operator=created).exists())

        new_session = Client()
        self.assertTrue(new_session.login(username=self.account["username"], password=self.account["password1"]))
        response = new_session.get(reverse("operators"))
        self.assertContains(response, "System administrator", count=2)
        self.assertContains(response, "Change password", count=1)
        self.assertEqual(response.context["administrators"], [created, self.admin])
        self.assertContains(new_session.get(reverse("operator_password")), "second-admin")

        event = OperatorActivity.objects.get()
        self.assertEqual((event.operator, event.action, event.subject), (self.admin, "System administrator created", "second-admin"))
        self.assertTrue(event.administrator_only)
        activity = self.client.get(reverse("activity"))
        self.assertContains(activity, "System administrator created")
        self.assertNotContains(activity, self.account["password1"])

    def test_creation_requires_administrator_and_csrf(self):
        self.assertEqual(self.client.post(self.url, self.account).status_code, 302)
        for account in (self.staff, self.scoped):
            self.client.force_login(account)
            self.assertEqual(self.client.get(self.url).status_code, 403)
            self.assertEqual(self.client.post(self.url, self.account).status_code, 403)
        protected = Client(enforce_csrf_checks=True)
        protected.force_login(self.admin)
        self.assertEqual(protected.post(self.url, self.account).status_code, 403)
        self.assertFalse(get_user_model().objects.filter(username=self.account["username"]).exists())
        self.assertFalse(OperatorActivity.objects.exists())

    def test_disable_revokes_all_sessions_and_preserves_one_active_administrator(self):
        other = get_user_model().objects.create_superuser("second-admin", password=self.account["password1"])
        sessions = [Client(), Client()]
        for client in sessions:
            client.force_login(other)
        session_keys = [client.session.session_key for client in sessions]
        url = reverse("operator_admin_disable", args=[other.pk])
        self.client.force_login(self.scoped)
        self.assertEqual(self.client.post(url).status_code, 403)
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(url), "Disable administrator")
        self.assertTrue(get_user_model().objects.get(pk=other.pk).is_active)
        self.assertRedirects(self.client.post(url), reverse("operators"))
        other.refresh_from_db()
        self.assertFalse(other.is_active)
        self.assertFalse(Session.objects.filter(pk__in=session_keys).exists())
        for client in sessions:
            self.assertEqual(client.get(reverse("operators")).status_code, 302)
            self.assertFalse(client.login(username=other.username, password=self.account["password1"]))
        self.assertContains(
            self.client.post(reverse("operator_admin_disable", args=[self.admin.pk])),
            "At least one system administrator must remain enabled.",
        )
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.is_active)
        event = OperatorActivity.objects.get(action="System administrator disabled")
        self.assertEqual((event.operator, event.subject), (self.admin, other.username))

    def test_administrator_can_sign_out_by_disabling_their_own_account(self):
        other = get_user_model().objects.create_superuser("second-admin")
        self.client.force_login(self.admin)
        self.assertRedirects(self.client.post(reverse("operator_admin_disable", args=[self.admin.pk])), reverse("login"))
        self.assertEqual(self.client.get(reverse("operators")).status_code, 302)
        self.admin.refresh_from_db()
        other.refresh_from_db()
        self.assertFalse(self.admin.is_active)
        self.assertTrue(other.is_active)
