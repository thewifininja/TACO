from datetime import timedelta
from uuid import uuid4

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils import timezone

from credentials.models import MAX_KEY_CLIENTS, KeyClientLimit


class FortiGate(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    name = models.CharField(max_length=100)
    origin = models.URLField(max_length=255)
    vdom = models.CharField(max_length=35)
    encrypted_token = models.BinaryField(editable=False)
    ca_pem = models.TextField(blank=True)
    skip_certificate_validation = models.BooleanField(default=False)
    inventory = models.JSONField(default=dict, editable=False)
    scanned_at = models.DateTimeField(null=True, editable=False)
    schedule_inventory = models.JSONField(default=dict, editable=False)
    schedules_scanned_at = models.DateTimeField(null=True, editable=False)
    profile = models.CharField(max_length=100, blank=True, editable=False)

    class Meta:
        ordering = ["name", "pk"]


class FortiGateProfileCreation(models.Model):
    target = models.ForeignKey(FortiGate, on_delete=models.PROTECT)
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    profile = models.CharField(max_length=35)
    created_at = models.DateTimeField(auto_now_add=True)


class DeploymentPolicy(models.Model):
    target = models.ForeignKey(FortiGate, on_delete=models.PROTECT, related_name="policies")
    origin = models.URLField(max_length=255, editable=False)
    vdom = models.CharField(max_length=35, editable=False)
    profile = models.CharField(max_length=100, editable=False)
    name = models.CharField(max_length=100)
    local_group = models.ForeignKey("directory.LocalGroup", on_delete=models.PROTECT, null=True, blank=True)
    remote_group = models.ForeignKey("directory.RemoteUserGroup", on_delete=models.PROTECT, null=True, blank=True)
    priority = models.PositiveIntegerField(default=100)
    vlan = models.PositiveIntegerField()
    group_limit = models.PositiveIntegerField()
    group_headroom = models.PositiveIntegerField(default=0)
    max_profile_groups = models.PositiveIntegerField()
    max_profile_keys = models.PositiveIntegerField()
    approved_groups = models.JSONField(default=list)
    allow_create = models.BooleanField(default=False)
    auto_provision_local = models.BooleanField(default=False)
    deliver_new_remote_keys = models.BooleanField(default=False)
    prefix = models.CharField(max_length=27, blank=True)
    client_limit_mode = models.CharField(max_length=9, choices=KeyClientLimit.choices, default=KeyClientLimit.DEFAULT)
    max_key_clients = models.PositiveIntegerField(
        null=True, blank=True, validators=[MinValueValidator(1), MaxValueValidator(MAX_KEY_CLIENTS)],
    )
    psk_schedule = models.CharField(max_length=35, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name", "pk"]
        constraints = [
            models.CheckConstraint(
                condition=(
                    models.Q(client_limit_mode__in=[KeyClientLimit.DEFAULT, KeyClientLimit.UNLIMITED], max_key_clients__isnull=True)
                    | models.Q(
                        client_limit_mode=KeyClientLimit.SPECIFIED, max_key_clients__isnull=False,
                        max_key_clients__range=(1, MAX_KEY_CLIENTS),
                    )
                ),
                name="deployment_policy_valid_key_client_limit",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(local_group__isnull=False, remote_group__isnull=True)
                    | models.Q(local_group__isnull=True, remote_group__isnull=False)
                ),
                name="deployment_policy_exactly_one_user_group",
            ),
            models.UniqueConstraint(
                fields=["target", "origin", "vdom", "profile", "name"],
                name="unique_deployment_policy_name_per_profile",
            ),
        ]

    @property
    def group_label(self):
        if self.local_group_id:
            return f"Local · {self.local_group.name}"
        return f"Remote · {self.remote_group.connection.name} · {self.remote_group.name}"


class FortiGateKeyPlacement(models.Model):
    target = models.ForeignKey(FortiGate, on_delete=models.PROTECT)
    origin = models.URLField(max_length=255)
    vdom = models.CharField(max_length=35)
    profile = models.CharField(max_length=100)
    group = models.CharField(max_length=35)
    entry = models.CharField(max_length=35)
    vlan = models.PositiveIntegerField()
    local_key = models.ForeignKey("credentials.LocalPsk", null=True, on_delete=models.PROTECT)
    remote_key = models.ForeignKey("credentials.RemotePsk", null=True, on_delete=models.PROTECT)
    recorded_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    recorded_at = models.DateTimeField(auto_now_add=True)
    verified_at = models.DateTimeField(auto_now=True)
    deployed_revision = models.PositiveIntegerField(null=True, editable=False)
    policy = models.ForeignKey(DeploymentPolicy, null=True, on_delete=models.PROTECT)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=(models.Q(local_key__isnull=False, remote_key__isnull=True)
                           | models.Q(local_key__isnull=True, remote_key__isnull=False)),
                name="placement_exactly_one_key",
            ),
            models.UniqueConstraint(
                fields=["target", "origin", "vdom", "profile", "group", "entry"],
                name="unique_fortigate_key_location",
            ),
            models.UniqueConstraint(
                fields=["target", "origin", "vdom", "profile", "local_key"],
                condition=models.Q(local_key__isnull=False), name="unique_local_key_placement_per_profile",
            ),
            models.UniqueConstraint(
                fields=["target", "origin", "vdom", "profile", "remote_key"],
                condition=models.Q(remote_key__isnull=False), name="unique_remote_key_placement_per_profile",
            ),
        ]


class FortiGateKeyRemoval(models.Model):
    target = models.ForeignKey(FortiGate, on_delete=models.PROTECT)
    policy = models.ForeignKey(DeploymentPolicy, null=True, on_delete=models.SET_NULL)
    remote_key = models.ForeignKey("credentials.RemotePsk", null=True, on_delete=models.SET_NULL)
    origin = models.URLField(max_length=255)
    vdom = models.CharField(max_length=35)
    profile = models.CharField(max_length=100)
    group = models.CharField(max_length=35)
    entry = models.CharField(max_length=35)
    vlan = models.PositiveIntegerField()
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    occurred_at = models.DateTimeField(auto_now_add=True)


class FortiGateKeyReplacement(models.Model):
    target = models.ForeignKey(FortiGate, on_delete=models.PROTECT)
    policy = models.ForeignKey(DeploymentPolicy, null=True, on_delete=models.SET_NULL)
    profile = models.CharField(max_length=100)
    group = models.CharField(max_length=35)
    entry = models.CharField(max_length=35)
    revision = models.PositiveIntegerField()
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    occurred_at = models.DateTimeField(auto_now_add=True)


class FortiGateKeyRetirement(models.Model):
    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        FAILED = "failed", "Needs review"

    target = models.ForeignKey(FortiGate, on_delete=models.PROTECT)
    origin = models.URLField(max_length=255)
    vdom = models.CharField(max_length=35)
    profile = models.CharField(max_length=100)
    group = models.CharField(max_length=35)
    entry = models.CharField(max_length=35)
    vlan = models.PositiveIntegerField()
    deployed_revision = models.PositiveIntegerField(null=True)
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.QUEUED, db_index=True)
    error = models.CharField(max_length=240, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(
            fields=["target", "origin", "vdom", "profile", "group", "entry"], name="unique_pending_key_retirement",
        )]


class FortiGateRemovalThreshold(models.Model):
    target = models.ForeignKey(FortiGate, on_delete=models.PROTECT)
    origin = models.URLField(max_length=255)
    vdom = models.CharField(max_length=35)
    profile = models.CharField(max_length=100)
    unlimited = models.BooleanField(default=False)
    max_removals = models.PositiveIntegerField(default=5)
    max_percent = models.PositiveSmallIntegerField(default=25, validators=[MaxValueValidator(100)])

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["target", "origin", "vdom", "profile"], name="unique_removal_threshold_scope"),
            models.CheckConstraint(condition=models.Q(max_percent__lte=100), name="removal_threshold_percent_at_most_100"),
        ]


class FortiGatePreviewSchedule(models.Model):
    target = models.ForeignKey(FortiGate, on_delete=models.CASCADE)
    origin = models.URLField(max_length=255)
    vdom = models.CharField(max_length=35)
    profile = models.CharField(max_length=100)
    interval_minutes = models.PositiveIntegerField(null=True, validators=[MinValueValidator(15), MaxValueValidator(10080)])
    next_run_at = models.DateTimeField(null=True, db_index=True)
    change_pending_at = models.DateTimeField(null=True, db_index=True)
    auto_apply = models.BooleanField(default=False)
    auto_replace = models.BooleanField(default=False)
    auto_pending_at = models.DateTimeField(null=True, db_index=True)
    auto_claim = models.UUIDField(null=True, editable=False)
    auto_started_at = models.DateTimeField(null=True, editable=False)
    auto_dirty = models.BooleanField(default=False, editable=False)
    auto_issue = models.CharField(max_length=255, blank=True)
    auto_held_placements = models.JSONField(default=list, blank=True)

    @property
    def auto_interrupted(self):
        return bool(self.auto_claim and (
            not self.auto_started_at or self.auto_started_at <= timezone.now() - timedelta(minutes=10)
        ))

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["target", "origin", "vdom", "profile"], name="unique_fortigate_preview_schedule",
            ),
        ]


class FortiGatePreviewRun(models.Model):
    class Status(models.TextChoices):
        RUNNING = "running", "Running"
        SUCCEEDED = "succeeded", "Succeeded"
        FAILED = "failed", "Failed"

    class Trigger(models.TextChoices):
        DRIFT = "drift", "Periodic drift check"
        CHANGE = "change", "Input change"
        BOTH = "both", "Input change and drift check"

    schedule = models.ForeignKey(FortiGatePreviewSchedule, on_delete=models.CASCADE, related_name="runs")
    started_at = models.DateTimeField()
    finished_at = models.DateTimeField(null=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.RUNNING)
    trigger = models.CharField(max_length=8, choices=Trigger.choices, default=Trigger.DRIFT)
    error = models.TextField(blank=True)
    result = models.JSONField(default=dict)

    class Meta:
        ordering = ["-started_at", "-pk"]
        constraints = [
            models.UniqueConstraint(
                fields=["schedule"], condition=models.Q(status="running"), name="one_running_fortigate_preview",
            ),
        ]


class FortiGateRemovalAlert(models.Model):
    target = models.ForeignKey(FortiGate, on_delete=models.CASCADE)
    origin = models.URLField(max_length=255)
    vdom = models.CharField(max_length=35)
    profile = models.CharField(max_length=100)
    preview = models.ForeignKey(FortiGatePreviewRun, null=True, on_delete=models.SET_NULL)
    observed_at = models.DateTimeField()
    fingerprint = models.CharField(max_length=64, blank=True)
    removal_count = models.PositiveIntegerField(default=0)
    attempts = models.PositiveSmallIntegerField(default=0)
    next_attempt_at = models.DateTimeField(null=True, db_index=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["target", "origin", "vdom", "profile"], name="unique_fortigate_removal_alert"),
        ]
