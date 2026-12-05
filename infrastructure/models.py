from uuid import uuid4

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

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
    prefix = models.CharField(max_length=27, blank=True)
    client_limit_mode = models.CharField(max_length=9, choices=KeyClientLimit.choices, default=KeyClientLimit.DEFAULT)
    max_key_clients = models.PositiveIntegerField(
        null=True, blank=True, validators=[MinValueValidator(1), MaxValueValidator(MAX_KEY_CLIENTS)],
    )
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
