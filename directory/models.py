from uuid import uuid4

from django.conf import settings
from django.db import models
from django.db.models import Exists, OuterRef, Q


class SyncRun(models.Model):
    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        SUCCEEDED = "succeeded", "Succeeded"
        FAILED = "failed", "Failed"

    status = models.CharField(max_length=10, choices=Status, default=Status.QUEUED)
    source = models.CharField(max_length=32, default="mock")
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    requested_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True)
    claim_id = models.UUIDField(null=True)
    leased_until = models.DateTimeField(null=True)
    error = models.CharField(max_length=240, blank=True)
    content_digest = models.CharField(max_length=64, blank=True)
    scheduled = models.BooleanField(default=False)
    snapshot_compacted_at = models.DateTimeField(null=True, editable=False)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["source"],
                condition=Q(status__in=["queued", "running"]),
                name="one_active_sync_per_source",
            ),
        ]
        indexes = [models.Index(fields=["source", "status", "-id"])]


class OrgUnit(models.Model):
    run = models.ForeignKey(SyncRun, on_delete=models.CASCADE, related_name="org_units")
    external_id = models.CharField(max_length=255)
    path = models.CharField(max_length=1024)
    parent = models.ForeignKey("self", null=True, on_delete=models.CASCADE)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["run", "external_id"], name="unique_ou_per_sync"),
            models.UniqueConstraint(fields=["run", "path"], name="unique_ou_path_per_sync"),
        ]

    def __str__(self):
        return self.path


class DirectoryGroup(models.Model):
    run = models.ForeignKey(SyncRun, on_delete=models.CASCADE, related_name="groups")
    external_id = models.CharField(max_length=255)
    email = models.EmailField(blank=True)
    name = models.CharField(max_length=255, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["run", "external_id"], name="unique_group_per_sync"),
        ]

    def __str__(self):
        return self.name or self.email


class IdentityQuerySet(models.QuerySet):
    def managed(self):
        excluded = RemoteUserExclusion.objects.filter(source=OuterRef("run__source"), external_id=OuterRef("external_id"))
        return self.filter(~Exists(excluded))


class Identity(models.Model):
    run = models.ForeignKey(SyncRun, on_delete=models.CASCADE, related_name="identities")
    external_id = models.CharField(max_length=255)
    email = models.EmailField(blank=True)
    display_name = models.CharField(max_length=255)
    suspended = models.BooleanField(default=False)
    org_unit = models.ForeignKey(OrgUnit, on_delete=models.CASCADE)
    groups = models.ManyToManyField(DirectoryGroup, through="Membership")
    objects = IdentityQuerySet.as_manager()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["run", "external_id"], name="unique_identity_per_sync"),
        ]
        indexes = [models.Index(fields=["run", "email"])]


class Membership(models.Model):
    identity = models.ForeignKey(Identity, on_delete=models.CASCADE)
    group = models.ForeignKey(DirectoryGroup, on_delete=models.CASCADE)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["identity", "group"], name="unique_direct_membership"),
        ]


class LocalGroup(models.Model):
    name = models.CharField(max_length=120)

    class Meta:
        ordering = ["name", "pk"]
        constraints = [
            models.UniqueConstraint(
                models.functions.Lower("name"), name="unique_local_group_name",
                violation_error_code="unique", violation_error_message="A group with this name already exists.",
            ),
        ]

    def __str__(self):
        return self.name


class LocalIdentity(models.Model):
    username = models.CharField(max_length=150)
    display_name = models.CharField(max_length=255)
    email = models.EmailField(blank=True)
    first_key_email_recipient = models.EmailField(blank=True, editable=False)
    enabled = models.BooleanField(default=True)
    groups = models.ManyToManyField(LocalGroup, related_name="identities", blank=True)

    class Meta:
        ordering = ["username", "pk"]
        constraints = [
            models.UniqueConstraint(
                models.functions.Lower("username"), name="unique_local_identity_username",
                violation_error_code="unique",
                violation_error_message="A local user with this username already exists.",
            ),
        ]

    def __str__(self):
        return self.username


class DirectoryConnection(models.Model):
    class Provider(models.TextChoices):
        GOOGLE = "google", "Google Workspace"
        ENTRA = "entra", "Microsoft Entra ID"
        MOCK = "mock", "Sample directory"

    id = models.UUIDField(primary_key=True, default=uuid4, editable=False)
    name = models.CharField(max_length=100)
    provider = models.CharField(max_length=20, choices=Provider, default=Provider.GOOGLE)
    customer_id = models.CharField(max_length=24)
    subject = models.EmailField()
    tenant_id = models.UUIDField(null=True, blank=True)
    client_id = models.UUIDField(null=True, blank=True)
    encrypted_key = models.BinaryField(editable=False)
    psk_generation_settings = models.JSONField(default=dict, blank=True)
    prepare_on_sync = models.BooleanField(default=False)
    compact_old_snapshots = models.BooleanField(default=False)
    enabled = models.BooleanField(default=True)
    sync_interval_minutes = models.PositiveIntegerField(null=True)
    next_sync_at = models.DateTimeField(null=True, db_index=True)

    class Meta:
        ordering = ["name", "pk"]

    @property
    def source(self):
        return self.pk.hex


class RemoteUserExclusion(models.Model):
    source = models.CharField(max_length=32)
    external_id = models.CharField(max_length=255)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["source", "external_id"], name="unique_remote_user_exclusion")]


class RemoteUserGroup(models.Model):
    name = models.CharField(max_length=120)
    connection = models.ForeignKey(DirectoryConnection, on_delete=models.PROTECT, related_name="user_groups")

    class Meta:
        ordering = ["connection__name", "name", "pk"]
        constraints = [
            models.UniqueConstraint(
                models.functions.Lower("name"), "connection",
                name="unique_remote_user_group_name",
                violation_error_code="unique",
                violation_error_message="A group with this name already exists for this source.",
            ),
        ]


class RemoteGroupRule(models.Model):
    group = models.OneToOneField(RemoteUserGroup, on_delete=models.CASCADE, related_name="rule")
    source_group_id = models.CharField(max_length=255, blank=True)
    source_ou_id = models.CharField(max_length=255, blank=True)
    include_descendants = models.BooleanField(default=False)
    revision = models.PositiveIntegerField(default=1)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=(
                    (Q(source_group_id="") & ~Q(source_ou_id=""))
                    | (~Q(source_group_id="") & Q(source_ou_id="", include_descendants=False))
                ),
                name="remote_group_rule_one_source_selector",
            ),
        ]


class RemoteGroupMember(models.Model):
    group = models.ForeignKey(RemoteUserGroup, on_delete=models.CASCADE, related_name="members")
    identity = models.ForeignKey(Identity, on_delete=models.PROTECT)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["group", "identity"], name="unique_applied_remote_member"),
        ]


class RemoteGroupApply(models.Model):
    group = models.ForeignKey(RemoteUserGroup, on_delete=models.CASCADE, related_name="applications")
    snapshot = models.ForeignKey(SyncRun, on_delete=models.PROTECT)
    rule_revision = models.PositiveIntegerField()
    operator = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    created_at = models.DateTimeField(auto_now_add=True)
    added = models.PositiveIntegerField()
    removed = models.PositiveIntegerField()
    kept = models.PositiveIntegerField()
