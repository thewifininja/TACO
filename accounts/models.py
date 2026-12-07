from uuid import uuid4

from django.conf import settings
from django.db import models
from django.utils import timezone


class AdministratorSetup(models.Model):
    completed = models.BooleanField(default=False)


class KeyAccess(models.Model):
    operator = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="key_access")
    reveal_local = models.BooleanField("Reveal local Wi-Fi keys", default=False)
    reset_local = models.BooleanField("Reset local Wi-Fi keys", default=False)
    reveal_remote = models.BooleanField("Reveal remote Wi-Fi keys", default=False)
    reset_remote = models.BooleanField("Reset remote Wi-Fi keys", default=False)

    @property
    def local(self):
        return self.reveal_local or self.reset_local

    @property
    def remote(self):
        return self.reveal_remote or self.reset_remote


class OperatorActivity(models.Model):
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    occurred_at = models.DateTimeField(auto_now_add=True, db_index=True)
    action = models.CharField(max_length=100)
    subject = models.CharField(max_length=255)
    detail = models.CharField(max_length=255, blank=True)
    administrator_only = models.BooleanField(default=False)
    status = models.CharField(max_length=10, choices=[("succeeded", "Succeeded"), ("failed", "Failed")], default="succeeded")


class SmtpSettings(models.Model):
    class Security(models.TextChoices):
        STARTTLS = "starttls", "STARTTLS"
        TLS = "tls", "TLS from connection start"

    enabled = models.BooleanField(default=False)
    host = models.CharField(max_length=253)
    port = models.PositiveIntegerField(default=587)
    security = models.CharField(max_length=8, choices=Security.choices, default=Security.STARTTLS)
    username = models.CharField(max_length=254, blank=True)
    encrypted_password = models.BinaryField(default=bytes, editable=False)
    sender = models.EmailField()
    recipients = models.JSONField(default=list)
    base_url = models.URLField(max_length=255, blank=True)


class BackupDestination(models.Model):
    class Protocol(models.TextChoices):
        SFTP = "sftp", "SFTP"
        SMB = "smb", "SMB 3"
        FTPS = "ftps", "FTP over TLS (explicit)"
        FTP = "ftp", "FTP (unencrypted connection)"

    protocol = models.CharField(max_length=4, choices=Protocol.choices)
    host = models.CharField(max_length=253)
    port = models.PositiveIntegerField()
    folder = models.CharField(max_length=255)
    username = models.CharField(max_length=255)
    host_key = models.CharField(max_length=4096, blank=True)
    encrypted_password = models.BinaryField(editable=False)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=("protocol", "host", "port", "folder"), name="backup_storage_location"),
        ]


class BackupSettings(models.Model):
    interval_hours = models.PositiveSmallIntegerField(default=0)
    next_at = models.DateTimeField(null=True)
    encrypted_passphrase = models.BinaryField(default=bytes, editable=False)
    recovery_paused = models.BooleanField(default=False)
    destination = models.ForeignKey(BackupDestination, null=True, on_delete=models.PROTECT)


class BackupJob(models.Model):
    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        READY = "ready", "Ready"
        FAILED = "failed", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    created_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True)
    scheduled = models.BooleanField(default=False)
    destination = models.ForeignKey(BackupDestination, null=True, on_delete=models.PROTECT)
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.QUEUED, db_index=True)
    encrypted_passphrase = models.BinaryField(default=bytes, editable=False)
    error = models.CharField(max_length=255, blank=True)
