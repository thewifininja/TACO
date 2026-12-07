from django.db.models import Exists, F, OuterRef, Q, Value
from django.db.models.functions import Coalesce
from django.utils import timezone

from .models import DeploymentPolicy, FortiGatePreviewSchedule
from .ownership import scope


def active_policies():
    return DeploymentPolicy.objects.filter(
        origin=F("target__origin"), vdom=F("target__vdom"), profile=F("target__profile"),
    ).exclude(profile="")


def automatic_schedules(schedules):
    local_provisioning = DeploymentPolicy.objects.filter(
        target_id=OuterRef("target_id"), origin=OuterRef("origin"), vdom=OuterRef("vdom"),
        profile=OuterRef("profile"), auto_provision_local=True, local_group_id__isnull=False,
    )
    return schedules.filter(Q(auto_apply=True) | Q(auto_replace=True) | Exists(local_provisioning))


def queue_scope(profile_scope, now):
    schedule, _ = FortiGatePreviewSchedule.objects.get_or_create(
        **profile_scope, defaults={"change_pending_at": now},
    )
    FortiGatePreviewSchedule.objects.filter(pk=schedule.pk).update(
        change_pending_at=Coalesce("change_pending_at", Value(now)),
    )


def queue_target(target):
    queue_scope(scope(target), timezone.now())


def queue_profiles(policies):
    scopes = policies.order_by("target_id", "origin", "vdom", "profile").values_list(
        "target_id", "origin", "vdom", "profile",
    ).distinct()
    now = timezone.now()
    for target_id, origin, vdom, profile in scopes:
        queue_scope({"target_id": target_id, "origin": origin, "vdom": vdom, "profile": profile}, now)


def queue_local_user(identity_id):
    queue_profiles(active_policies().filter(local_group__identities=identity_id))


def queue_remote_keys(connection_id, external_ids):
    queue_profiles(active_policies().filter(
        remote_group__connection_id=connection_id, remote_group__members__identity__external_id__in=external_ids,
    ))
