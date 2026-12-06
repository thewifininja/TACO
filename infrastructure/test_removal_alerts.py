from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from accounts.models import OperatorActivity, SmtpSettings
from accounts.smtp import SmtpDeliveryError

from . import removal_alerts
from .models import FortiGate, FortiGateRemovalAlert


class RemovalAlertsTests(TestCase):
    def setUp(self):
        self.target = FortiGate.objects.create(name="Lab", origin="https://fortigate.example.test", profile="Campus")
        self.config = SmtpSettings.objects.create(
            pk=1, enabled=True, host="smtp.example.test", sender="taco@example.test",
            recipients=["admin@example.test"], base_url="https://taco.example.test",
        )
        self.now = timezone.now()

    @patch("accounts.smtp.send")
    def test_same_hold_does_not_repeat_and_older_previews_cannot_restore_a_cleared_hold(self, send):
        removal_alerts.observe(self.target, "batch-a", 2, self.now)
        self.assertTrue(removal_alerts.process_one())
        removal_alerts.observe(self.target, "batch-a", 2, self.now + timedelta(seconds=1))
        self.assertFalse(removal_alerts.process_one())
        removal_alerts.observe(self.target, "batch-b", 3, self.now + timedelta(seconds=2))
        removal_alerts.observe(self.target, "", 0, self.now + timedelta(seconds=4))
        removal_alerts.observe(self.target, "batch-b", 3, self.now + timedelta(seconds=3))
        self.assertFalse(removal_alerts.process_one())
        removal_alerts.observe(self.target, "batch-a", 2, self.now + timedelta(seconds=5))
        self.assertTrue(removal_alerts.process_one())
        self.assertEqual(send.call_count, 2)

    @patch("accounts.smtp.send", side_effect=SmtpDeliveryError("fixture failure"))
    def test_failed_delivery_retries_then_records_failure(self, send):
        removal_alerts.observe(self.target, "batch-a", 2, self.now)
        self.assertTrue(removal_alerts.process_one())
        self.assertFalse(removal_alerts.process_one())
        for _ in range(len(removal_alerts.RETRY_DELAYS)):
            FortiGateRemovalAlert.objects.update(next_attempt_at=timezone.now())
            self.assertTrue(removal_alerts.process_one())
        self.assertEqual(send.call_count, 4)
        self.assertFalse(removal_alerts.process_one())
        self.assertTrue(OperatorActivity.objects.filter(action="Removal approval email failed", status="failed").exists())

    @patch("accounts.smtp.send")
    def test_disabled_email_and_retired_profile_do_not_send(self, send):
        removal_alerts.observe(self.target, "batch-a", 2, self.now)
        self.config.enabled = False
        self.config.save(update_fields=["enabled"])
        self.assertFalse(removal_alerts.process_one())
        self.config.enabled = True
        self.config.save(update_fields=["enabled"])
        FortiGate.objects.filter(pk=self.target.pk).update(profile="New profile")
        self.assertFalse(removal_alerts.process_one())
        send.assert_not_called()
