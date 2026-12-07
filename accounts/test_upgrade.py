from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.urls import reverse

from .models import OperatorActivity


class UpgradeSettingsTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_superuser("upgrade-admin")
        self.operator = get_user_model().objects.create_user("upgrade-operator", is_staff=True)
        self.url = reverse("local_updates")

    def test_updates_require_an_administrator_and_csrf(self):
        self.client.force_login(self.operator)
        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.assertEqual(self.client.post(self.url, {"action": "apply"}).status_code, 403)
        protected = Client(enforce_csrf_checks=True)
        protected.force_login(self.admin)
        self.assertEqual(protected.post(self.url, {"action": "apply"}).status_code, 403)

    @patch("taco.local_upgrade.is_container", return_value=True)
    @patch("taco.local_upgrade.command")
    def test_docker_switches_to_image_update_instructions(self, command, _container):
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(self.url), "docker extension update")
        self.assertNotContains(self.client.get(self.url), "Install update")
        self.assertRedirects(self.client.post(self.url, {"action": "apply"}), self.url)
        command.assert_not_called()

    @patch("taco.local_upgrade.unavailable_reason", return_value="")
    @patch("taco.local_upgrade.read_status", return_value={"state": "available"})
    @patch("taco.local_upgrade.command")
    def test_install_queues_only_the_fixed_host_service(self, command, _status, _reason):
        self.client.force_login(self.admin)
        self.assertRedirects(
            self.client.post(self.url, {"action": "apply", "branch": "request-supplied"}), self.url,
        )
        args = command.call_args.args[0]
        self.assertEqual(args[:2], ["systemd-run", "--user"])
        self.assertTrue(args[-2].endswith("/scripts/upgrade-local.sh"))
        self.assertEqual(args[-1], "apply")
        self.assertNotIn("request-supplied", args)
        self.assertTrue(OperatorActivity.objects.filter(action="Local upgrade requested").exists())
