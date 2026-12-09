from uuid import uuid4

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils import timezone

from .delivery_templates import DEFAULT_HTML, DEFAULT_TEXT


MAX_KEY_CLIENTS = 65535


class KeyClientLimit(models.TextChoices):
    DEFAULT = "default", "Use profile default"
    UNLIMITED = "unlimited", "Unlimited"
    SPECIFIED = "specified", "Set a maximum"


class LocalPsk(models.Model):
    identity = models.OneToOneField(
        "directory.LocalIdentity", on_delete=models.PROTECT, related_name="psk"
    )
    ciphertext = models.BinaryField(editable=False)
    key_fingerprint = models.CharField(max_length=64, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    revision = models.PositiveIntegerField(default=1)
    client_limit_mode = models.CharField(max_length=9, choices=KeyClientLimit.choices, null=True, blank=True)
    max_key_clients = models.PositiveIntegerField(
        null=True, blank=True, validators=[MinValueValidator(1), MaxValueValidator(MAX_KEY_CLIENTS)],
    )
    constraints_revision = models.PositiveIntegerField(default=0)
    psk_schedule = models.CharField(max_length=35, null=True, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=(
                    models.Q(client_limit_mode__isnull=True, max_key_clients__isnull=True)
                    | models.Q(
                        client_limit_mode__isnull=False, max_key_clients__isnull=True,
                        client_limit_mode__in=[KeyClientLimit.DEFAULT, KeyClientLimit.UNLIMITED],
                    )
                    | models.Q(
                        client_limit_mode__isnull=False, client_limit_mode=KeyClientLimit.SPECIFIED,
                        max_key_clients__isnull=False, max_key_clients__range=(1, MAX_KEY_CLIENTS),
                    )
                ),
                name="local_psk_valid_key_client_limit",
            ),
        ]


class PskEvent(models.Model):
    class Action(models.TextChoices):
        GENERATED = "generated", "Generated"
        MANUAL = "manual", "Entered manually"
        REVEALED = "revealed", "Revealed"
        RESET = "reset", "Reset"
        CONSTRAINT = "constraint", "Key constraints updated"

    credential = models.ForeignKey(LocalPsk, on_delete=models.PROTECT, related_name="events")
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    action = models.CharField(choices=Action, max_length=10)
    occurred_at = models.DateTimeField(auto_now_add=True)


class RemotePsk(models.Model):
    connection = models.ForeignKey("directory.DirectoryConnection", on_delete=models.PROTECT)
    external_id = models.CharField(max_length=255)
    ciphertext = models.BinaryField(editable=False)
    key_fingerprint = models.CharField(max_length=64, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    issued_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    revision = models.PositiveIntegerField(default=1)
    client_limit_mode = models.CharField(max_length=9, choices=KeyClientLimit.choices, null=True, blank=True)
    max_key_clients = models.PositiveIntegerField(
        null=True, blank=True, validators=[MinValueValidator(1), MaxValueValidator(MAX_KEY_CLIENTS)],
    )
    constraints_revision = models.PositiveIntegerField(default=0)
    psk_schedule = models.CharField(max_length=35, null=True, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["connection", "external_id"], name="unique_remote_psk_identity"),
            models.CheckConstraint(
                condition=(
                    models.Q(client_limit_mode__isnull=True, max_key_clients__isnull=True)
                    | models.Q(
                        client_limit_mode__isnull=False, max_key_clients__isnull=True,
                        client_limit_mode__in=[KeyClientLimit.DEFAULT, KeyClientLimit.UNLIMITED],
                    )
                    | models.Q(
                        client_limit_mode__isnull=False, client_limit_mode=KeyClientLimit.SPECIFIED,
                        max_key_clients__isnull=False, max_key_clients__range=(1, MAX_KEY_CLIENTS),
                    )
                ),
                name="remote_psk_valid_key_client_limit",
            ),
        ]


class RemotePskReveal(models.Model):
    credential = models.ForeignKey(RemotePsk, on_delete=models.PROTECT)
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    occurred_at = models.DateTimeField(auto_now_add=True)


class RemotePskChange(models.Model):
    credential = models.ForeignKey(RemotePsk, on_delete=models.PROTECT)
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    action = models.CharField(max_length=10, choices=[
        (PskEvent.Action.GENERATED, "Generated"),
        (PskEvent.Action.RESET, "Reset"),
        (PskEvent.Action.MANUAL, "Entered manually"),
        (PskEvent.Action.CONSTRAINT, "Key constraints updated"),
    ])
    occurred_at = models.DateTimeField(auto_now_add=True)


class PskDeliverySettings(models.Model):
    enabled = models.BooleanField(default=False)
    subject = models.CharField(max_length=180, default="Your Wi-Fi key")
    body = models.TextField(default=DEFAULT_TEXT)
    html_body = models.TextField(default=DEFAULT_HTML, blank=True)
    updated_at = models.DateTimeField(auto_now=True)


class PskRegeneration(models.Model):
    class Kind(models.TextChoices):
        LOCAL = "local", "Local users"
        REMOTE = "remote", "Remote users"

    class Status(models.TextChoices):
        DRAFT = "draft", "Awaiting approval"
        PENDING = "pending", "Scheduled"
        SUCCEEDED = "succeeded", "Completed"
        BLOCKED = "blocked", "Needs review"
        CANCELED = "canceled", "Canceled"

    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    kind = models.CharField(max_length=6, choices=Kind.choices)
    status = models.CharField(max_length=9, choices=Status.choices, default=Status.DRAFT)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    created_at = models.DateTimeField(default=timezone.now)
    approved_at = models.DateTimeField(null=True)
    run_at = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    plan = models.JSONField()
    error = models.CharField(max_length=255, blank=True)

    class Meta:
        indexes = [models.Index(fields=["status", "run_at"])]


class PskDelivery(models.Model):
    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        SENDING = "sending", "Sending"
        SENT = "sent", "Sent"
        FAILED = "failed", "Failed"
        CANCELED = "canceled", "Canceled"

    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    placement = models.ForeignKey("infrastructure.FortiGateKeyPlacement", null=True, on_delete=models.SET_NULL)
    first_local_key = models.OneToOneField(LocalPsk, null=True, on_delete=models.SET_NULL)
    first_remote_key = models.OneToOneField(RemotePsk, null=True, on_delete=models.SET_NULL)
    revision = models.PositiveIntegerField()
    recipient = models.EmailField()
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    created_at = models.DateTimeField(auto_now_add=True)
    claimed_at = models.DateTimeField(null=True)
    available_at = models.DateTimeField(default=timezone.now)
    sent_at = models.DateTimeField(null=True)
    redeemed_at = models.DateTimeField(null=True)
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.QUEUED)
    bulk_key_revision = models.CharField(max_length=80, blank=True)
    required_placements = models.JSONField(default=list, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["bulk_key_revision"],
                condition=~models.Q(bulk_key_revision="") & models.Q(status__in=["queued", "sending", "sent"]),
                name="unique_live_bulk_delivery_revision",
            ),
        ]
        indexes = [models.Index(fields=["status", "available_at", "created_at"])]


class PskReplacementEmail(models.Model):
    regeneration = models.ForeignKey(PskRegeneration, null=True, on_delete=models.CASCADE, related_name="replacement_emails")
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    local_key = models.ForeignKey(LocalPsk, null=True, on_delete=models.CASCADE)
    remote_key = models.ForeignKey(RemotePsk, null=True, on_delete=models.CASCADE)
    revision = models.PositiveIntegerField()
    recipient = models.EmailField()
    required_placements = models.JSONField(default=list)
    confirmed_placement = models.ForeignKey("infrastructure.FortiGateKeyPlacement", null=True, on_delete=models.SET_NULL)
    delivery = models.OneToOneField(PskDelivery, null=True, on_delete=models.PROTECT, related_name="replacement_email")
    canceled_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=(models.Q(local_key__isnull=False, remote_key__isnull=True)
                           | models.Q(local_key__isnull=True, remote_key__isnull=False)),
                name="replacement_email_exactly_one_key",
            ),
            models.UniqueConstraint(fields=["local_key", "revision"], name="unique_local_replacement_email_revision"),
            models.UniqueConstraint(fields=["remote_key", "revision"], name="unique_remote_replacement_email_revision"),
        ]
