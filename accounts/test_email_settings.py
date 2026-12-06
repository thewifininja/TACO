from smtplib import SMTPAuthenticationError
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse

from . import smtp
from .models import OperatorActivity, SmtpSettings


class EmailSettingsTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_superuser("mail-admin")
        self.url = reverse("email_settings")
        self.test_url = reverse("email_test")
        self.settings_data = {
            "host": "smtp.example.test", "port": 587, "security": "starttls",
            "username": "relay-user", "password": "fixture-smtp-credentials",
            "sender": "taco@example.test", "recipients": "admin@example.test, backup@example.test\nadmin@example.test",
            "base_url": "https://taco.example.test/", "enabled": "on",
        }

    def test_configuration_is_private_and_saved_password_is_bound_to_its_relay(self):
        self.client.force_login(self.admin)
        self.assertRedirects(self.client.post(self.url, self.settings_data), self.url)
        config = SmtpSettings.objects.get(pk=1)
        self.assertNotIn(self.settings_data["password"].encode(), bytes(config.encrypted_password))
        self.assertEqual(smtp.decrypt_password(config), self.settings_data["password"])
        self.assertEqual(config.recipients, ["admin@example.test", "backup@example.test"])
        self.assertNotContains(self.client.get(self.url), self.settings_data["password"])
        self.assertRedirects(self.client.post(self.url, {**self.settings_data, "password": ""}), self.url)
        self.assertContains(
            self.client.post(self.url, {**self.settings_data, "host": "new.example.test", "password": ""}),
            "Enter the SMTP password for this connection.",
        )
        config.refresh_from_db()
        self.assertEqual(config.host, "smtp.example.test")
        self.assertContains(
            self.client.get(reverse("activity")), "Email settings saved",
        )
        self.assertNotContains(self.client.get(reverse("activity")), self.settings_data["password"])

    def test_sends_with_verified_starttls_and_redacts_mail_errors(self):
        self.client.force_login(self.admin)
        self.assertRedirects(self.client.post(self.url, self.settings_data), self.url)
        with patch("smtplib.SMTP") as smtp_client:
            relay = smtp_client.return_value
            self.assertContains(self.client.post(self.test_url, follow=True), "Test email accepted")
            relay.starttls.assert_called_once()
            self.assertTrue(relay.starttls.call_args.kwargs["context"].check_hostname)
            relay.login.assert_called_once_with(self.settings_data["username"], self.settings_data["password"])
            sender, recipients, message = relay.sendmail.call_args.args
            self.assertEqual(sender, self.settings_data["sender"])
            self.assertEqual(recipients, ["admin@example.test", "backup@example.test"])
            self.assertIn(b"Subject: TACO email test", message)
            relay.login.side_effect = SMTPAuthenticationError(535, b"raw relay detail")
            failed = self.client.post(self.test_url, follow=True)
            self.assertContains(failed, "Could not send mail")
            self.assertNotContains(failed, "raw relay detail")
        self.assertTrue(OperatorActivity.objects.filter(action="Test email failed", status="failed").exists())

    def test_key_delivery_can_configure_relay_without_a_base_url(self):
        self.client.force_login(self.admin)
        data = {**self.settings_data, "base_url": "", "recipients": "", "enabled": ""}
        self.assertRedirects(self.client.post(self.url, data), self.url)
        config = SmtpSettings.objects.get(pk=1)
        self.assertEqual(config.base_url, "")
        self.assertEqual(config.recipients, [])
        response = self.client.post(self.url, {**data, "enabled": "on"})
        self.assertContains(response, "Enter the address to use in removal alert links.")
        self.assertContains(response, "Enter at least one administrator email address for removal alerts.")

    def test_email_settings_and_test_delivery_are_administrator_only(self):
        staff = get_user_model().objects.create_user("regular-staff", is_staff=True)
        self.client.force_login(staff)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.assertEqual(self.client.post(self.url, self.settings_data).status_code, 403)
        self.assertEqual(self.client.post(self.test_url).status_code, 403)
        protected = Client(enforce_csrf_checks=True)
        protected.force_login(self.admin)
        self.assertEqual(protected.post(self.test_url).status_code, 403)
