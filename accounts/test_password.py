from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse

from .models import KeyAccess, OperatorActivity


class AdministratorPasswordTests(TestCase):
    old_password = "Fixture current password 12!"
    new_password = "Fixture replacement password 34!"

    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_superuser("system-operator", password=cls.old_password)
        cls.scoped = get_user_model().objects.create_user("scoped-operator", is_staff=True)
        KeyAccess.objects.create(operator=cls.scoped, reveal_local=True)

    def setUp(self):
        self.url = reverse("operator_password")
        self.data = {"old_password": self.old_password, "new_password1": self.new_password, "new_password2": self.new_password}

    def test_operators_settings_lists_system_account(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("operators"))
        self.assertContains(response, "System administrator")
        self.assertContains(response, self.admin.get_username())
        self.assertContains(response, self.scoped.get_username())
        self.assertContains(response, 'class="settings-nav" aria-label="Settings"')
        self.assertContains(response, self.url)

    def test_password_change_keeps_current_session_and_expires_other_sessions(self):
        self.client.force_login(self.admin)
        other_session = Client()
        other_session.force_login(self.admin)
        self.assertRedirects(self.client.post(self.url, self.data), reverse("operators"))
        self.assertEqual(self.client.get(reverse("operators")).status_code, 200)
        self.assertEqual(other_session.get(reverse("operators")).status_code, 302)
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.check_password(self.new_password))
        self.assertFalse(self.admin.check_password(self.old_password))
        event = OperatorActivity.objects.get()
        self.assertEqual((event.operator, event.subject), (self.admin, self.admin.get_username()))
        response = self.client.get(reverse("activity"))
        self.assertContains(response, "Administrator password changed")
        self.assertNotContains(response, self.old_password)
        self.assertNotContains(response, self.new_password)

    def test_password_change_requires_current_password_csrf_and_admin_access(self):
        self.assertEqual(self.client.get(self.url).status_code, 302)
        self.client.force_login(self.scoped)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.assertEqual(self.client.post(self.url, self.data).status_code, 403)
        protected = Client(enforce_csrf_checks=True)
        protected.force_login(self.admin)
        self.assertEqual(protected.post(self.url, self.data).status_code, 403)
        self.client.force_login(self.admin)
        response = self.client.post(self.url, {**self.data, "old_password": "Incorrect password"})
        self.assertTrue(response.context["form"]["old_password"].errors)
        response = self.client.post(self.url, {**self.data, "new_password1": "short", "new_password2": "short"})
        self.assertTrue(response.context["form"]["new_password2"].errors)
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.check_password(self.old_password))
        self.assertFalse(OperatorActivity.objects.exists())
