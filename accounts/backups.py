from datetime import timedelta
from hashlib import sha256
from hmac import digest
import os
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryFile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.db import DatabaseError, connection, transaction
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from .activity import record_activity
from .backup_data import create_backup
from .backup_file import BackupError
from .backup_storage import connect, remote_path, upload
from .models import BackupJob, BackupSettings


LOCK = 724631108
CONTEXT = b"TACO backup scheduler v1"
DESTINATION_CONTEXT = b"TACO backup storage credentials v1"


def passphrase_cipher(context):
    return AESGCM(digest(settings.SECRET_KEY.encode(), context, sha256))


@sensitive_variables()
def seal(passphrase, *, context=CONTEXT):
    nonce = os.urandom(12)
    return nonce + passphrase_cipher(context).encrypt(nonce, passphrase.encode(), context)


@sensitive_variables()
def unseal(value, *, context=CONTEXT):
    data = bytes(value)
    return passphrase_cipher(context).decrypt(data[:12], data[12:], context).decode()


def archive_name(job):
    stamp = job.created_at.strftime("%Y%m%dT%H%M%SZ")
    return f"taco-{stamp}-{job.pk}.tacobak"


def archive_path(job):
    return settings.BACKUP_DIR / archive_name(job)


@transaction.atomic
def claim():
    BackupJob.objects.filter(status=BackupJob.Status.RUNNING).update(
        status=BackupJob.Status.FAILED, error="The previous backup was interrupted.",
        finished_at=timezone.now(), encrypted_passphrase=b"",
    )
    schedule = BackupSettings.objects.select_for_update().filter(pk=1, interval_hours__gt=0).first()
    now = timezone.now()
    if schedule and schedule.next_at and schedule.next_at <= now and not schedule.recovery_paused:
        BackupJob.objects.create(
            scheduled=True, encrypted_passphrase=schedule.encrypted_passphrase,
            destination_id=schedule.destination_id,
        )
        schedule.next_at = now + timedelta(hours=schedule.interval_hours)
        schedule.save(update_fields=["next_at"])
    job = BackupJob.objects.filter(status=BackupJob.Status.QUEUED).order_by("created_at", "pk").first()
    if job:
        job.status = BackupJob.Status.RUNNING
        job.save(update_fields=["status"])
    return job


@sensitive_variables()
def write_archive(job):
    directory = settings.BACKUP_DIR
    if directory == settings.RECOVERY_STATE_DIR / "backups":
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not directory.is_dir():
        raise BackupError("The configured backup destination is unavailable.")
    with NamedTemporaryFile(mode="w+b", dir=directory, delete=False) as output:
        temporary = Path(output.name)
        try:
            create_backup(output, unseal(job.encrypted_passphrase))
            output.flush()
            os.fsync(output.fileno())
            temporary.replace(archive_path(job))
        finally:
            temporary.unlink(missing_ok=True)


@sensitive_variables()
def upload_archive(job):
    destination = job.destination
    with TemporaryFile(mode="w+b") as output:
        create_backup(output, unseal(job.encrypted_passphrase))
        output.seek(0)
        with connect(destination, unseal(destination.encrypted_password, context=DESTINATION_CONTEXT)) as storage:
            upload(storage, remote_path(destination, archive_name(job)), output)


@sensitive_variables()
def download_archive(job):
    destination = job.destination
    output = TemporaryFile(mode="w+b")
    try:
        with connect(destination, unseal(destination.encrypted_password, context=DESTINATION_CONTEXT)) as storage:
            storage.get(remote_path(destination, archive_name(job)), output)
        output.seek(0)
    except BaseException:
        output.close()
        raise
    return output


def process_one():
    if connection.vendor != "postgresql":
        return False
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_lock(%s)", [LOCK])
        if not cursor.fetchone()[0]:
            return False
        try:
            job = claim()
            if not job:
                return False
            try:
                if job.destination_id:
                    upload_archive(job)
                else:
                    write_archive(job)
            except BackupError as error:
                job.status = BackupJob.Status.FAILED
                job.error = str(error)
            except (BackupError, OSError, InvalidTag, ValueError, DatabaseError):
                job.status = BackupJob.Status.FAILED
                job.error = "Could not create the backup. Check the destination, free space, and encryption keys."
            else:
                job.status = BackupJob.Status.READY
            job.encrypted_passphrase = b""
            job.finished_at = timezone.now()
            job.save(update_fields=["status", "error", "encrypted_passphrase", "finished_at"])
            record_activity(
                None, "Backup created" if job.status == BackupJob.Status.READY else "Backup failed",
                "TACO", administrator_only=True, status="succeeded" if job.status == BackupJob.Status.READY else "failed",
            )
            return True
        finally:
            cursor.execute("SELECT pg_advisory_unlock(%s)", [LOCK])
