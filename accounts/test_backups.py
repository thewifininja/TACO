from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase
from django.urls import reverse
from django.utils import timezone

from . import backups
from .backup_file import BackupError, decrypt, encrypt
from .backup_data import manifest, portable_tables
from .models import BackupDestination, BackupJob, BackupSettings


class BackupFileTests(SimpleTestCase):
    def test_passphrase_and_archive_integrity(self):
        archive = BytesIO()
        encrypt(BytesIO(b"backup payload"), archive, "sample backup passphrase")
        self.assertNotIn(b"backup payload", archive.getvalue())
        clean = BytesIO()
        archive.seek(0)
        decrypt(archive, clean, "sample backup passphrase")
        self.assertEqual(clean.read(), b"backup payload")
        for damaged, phrase in [
            (archive.getvalue(), "incorrect passphrase"),
            (archive.getvalue()[:-3] + b"bad", "sample backup passphrase"),
        ]:
            with self.assertRaisesRegex(BackupError, "incorrect or the file is damaged"):
                decrypt(BytesIO(damaged), BytesIO(), phrase)


class BackupSettingsTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_superuser("backup-admin")
        cls.operator = get_user_model().objects.create_user("backup-operator", is_staff=True)

    def test_only_administrators_can_queue_or_download(self):
        job = BackupJob.objects.create(status=BackupJob.Status.READY)
        download = reverse("backup_download", args=[job.pk])
        settings_url = reverse("backup_settings")
        self.client.force_login(self.operator)
        self.assertEqual(self.client.get(download).status_code, 403)
        self.assertEqual(self.client.post(settings_url, {"action": "create", "passphrase": "sample passphrase"}).status_code, 403)
        self.client.force_login(self.admin)
        with TemporaryDirectory() as directory, self.settings(BACKUP_DIR=Path(directory)):
            backups.archive_path(job).write_bytes(b"encrypted sample")
            response = self.client.get(download)
            self.assertEqual(b"".join(response.streaming_content), b"encrypted sample")
            self.assertIn("attachment", response["Content-Disposition"])
        self.assertRedirects(self.client.post(settings_url, {"action": "create", "passphrase": "sample passphrase"}), settings_url)
        queued = BackupJob.objects.get(status=BackupJob.Status.QUEUED)
        self.assertNotIn(b"sample passphrase", bytes(queued.encrypted_passphrase))
        self.assertEqual(backups.unseal(queued.encrypted_passphrase), "sample passphrase")

    def test_due_schedule_queues_only_one_job(self):
        BackupSettings.objects.create(
            pk=1, interval_hours=24, next_at=timezone.now(), encrypted_passphrase=backups.seal("sample passphrase"),
        )
        job = backups.claim()
        self.assertTrue(job.scheduled)
        self.assertIsNone(backups.claim())
        self.assertEqual(BackupJob.objects.count(), 1)
        self.assertGreater(BackupSettings.objects.get().next_at, timezone.now())

    @patch("accounts.backup_views.test_destination")
    def test_remote_destination_validates_before_saving_and_is_pinned_to_job(self, probe):
        settings_url = reverse("backup_settings")
        self.client.force_login(self.admin)
        data = {
            "action": "destination", "protocol": "smb", "host": "backup-nas",
            "folder": r"archives\taco", "username": "backup", "password": "dummy-server-password",
        }
        probe.side_effect = BackupError("Cannot reach the share.")
        response = self.client.post(settings_url, data)
        self.assertContains(response, "Cannot reach the share.")
        self.assertNotContains(response, data["password"])
        self.assertFalse(BackupDestination.objects.exists())

        probe.side_effect = None
        self.assertRedirects(self.client.post(settings_url, data), settings_url)
        config = BackupSettings.objects.get()
        target = config.destination
        self.assertEqual((target.port, target.folder), (445, "archives/taco"))
        self.assertNotIn(data["password"].encode(), bytes(target.encrypted_password))
        self.assertEqual(
            backups.unseal(target.encrypted_password, context=backups.DESTINATION_CONTEXT), data["password"],
        )
        self.assertRedirects(
            self.client.post(settings_url, {"action": "schedule", "interval": "24", "passphrase": "sample passphrase"}),
            settings_url,
        )
        BackupSettings.objects.update(next_at=timezone.now())
        job = backups.claim()
        self.assertTrue(job.scheduled)
        self.assertEqual(job.destination, target)
        self.assertRedirects(self.client.post(settings_url, {**data, "host": "second-nas"}), settings_url)
        self.assertEqual(BackupJob.objects.get(pk=job.pk).destination, target)
        self.assertRedirects(self.client.post(settings_url, {"action": "disconnect"}), settings_url)
        config.refresh_from_db()
        self.assertEqual(config.interval_hours, 0)
        self.assertIsNone(config.destination_id)

    @patch("accounts.backup_views.test_destination")
    def test_sftp_requires_host_key_unless_administrator_skips_verification(self, probe):
        settings_url = reverse("backup_settings")
        data = {
            "action": "destination", "protocol": "sftp", "host": "backup-nas", "folder": "/backups",
            "username": "backup", "password": "dummy-server-password",
        }
        self.client.force_login(self.operator)
        bypass = {**data, "skip_host_key": "on"}
        self.assertEqual(self.client.post(settings_url, bypass).status_code, 403)
        self.client.force_login(self.admin)
        self.assertContains(self.client.post(settings_url, data), "Enter a valid OpenSSH public host key")
        probe.assert_not_called()
        self.assertRedirects(self.client.post(settings_url, bypass), settings_url)
        self.assertEqual(BackupSettings.objects.get().destination.host_key, "")
        self.assertEqual(probe.call_args.args[0].host_key, "")
        self.assertContains(self.client.get(settings_url), "SFTP host-key verification is off.")

    def test_destination_schema_is_excluded_from_portable_backups(self):
        tables = portable_tables()
        self.assertNotIn(BackupDestination._meta.db_table, tables)
        self.assertNotIn(["accounts", "0008_backup_destinations"], manifest(tables)["migrations"])

    def test_restore_route_is_closed_after_setup(self):
        self.assertEqual(self.client.get(reverse("restore_backup"), secure=True).status_code, 404)
