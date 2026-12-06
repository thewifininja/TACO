from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase
from django.urls import reverse
from django.utils import timezone

from . import backups
from .backup_file import BackupError, decrypt, encrypt
from .models import BackupJob, BackupSettings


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

    def test_restore_route_is_closed_after_setup(self):
        self.assertEqual(self.client.get(reverse("restore_backup"), secure=True).status_code, 404)
