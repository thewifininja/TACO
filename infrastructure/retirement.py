from copy import copy

from django.db import transaction

from credentials.models import PskDelivery

from .fortigate import DiscoveryError, remove_keys_from_profile
from .models import FortiGate, FortiGateKeyPlacement, FortiGateKeyRemoval, FortiGateKeyRetirement
from .profile import fortigate_access, policies_for, profile_request
from .provisioning import ProvisioningCheckError, profile_groups
from .preview_events import queue_profiles
from .remote_removal import verify_removals


BATCH_SIZE = 100
SCOPE = ("target_id", "origin", "vdom", "profile")
LOCATION = (*SCOPE, "group", "entry")


def enqueue(placements, operator):
    while batch := list(placements.order_by("pk").values(
        "pk", *LOCATION, "vlan", "deployed_revision",
    )[:BATCH_SIZE]):
        ids = [record.pop("pk") for record in batch]
        FortiGateKeyRetirement.objects.bulk_create([
            FortiGateKeyRetirement(**record, operator=operator) for record in batch
        ], update_conflicts=True, unique_fields=["target", "origin", "vdom", "profile", "group", "entry"],
            update_fields=["operator", "vlan", "deployed_revision", "status", "error"])
        PskDelivery.objects.filter(placement_id__in=ids, status__in=[
            PskDelivery.Status.QUEUED, PskDelivery.Status.SENDING,
        ]).update(status=PskDelivery.Status.CANCELED)
        FortiGateKeyPlacement.objects.filter(pk__in=ids).delete()


def scope(job):
    return {field: getattr(job, field) for field in SCOPE}


def removal_entries(target, inventory, jobs):
    groups = {group["name"].casefold(): group for group in profile_groups(target, inventory)}
    recorded = set(FortiGateKeyPlacement.objects.filter(**scope(jobs[0])).values_list("group", "entry"))
    recorded = {(group.casefold(), entry.casefold()) for group, entry in recorded}
    entries, confirmed, failed = [], [], []
    for job in jobs:
        group = groups.get(job.group.casefold())
        matches = [] if group is None else [entry for entry in group["key_names"] if entry.casefold() == job.entry.casefold()]
        if (job.group.casefold(), job.entry.casefold()) in recorded:
            failed.append(job)
        elif not matches:
            confirmed.append(job)
        elif (group["name"] != job.group or matches != [job.entry] or group["vlan"] != job.vlan
              or (job.deployed_revision is not None and group.get("key_revisions", {}).get(job.entry) != job.deployed_revision)):
            failed.append(job)
        else:
            entries.append({"group": job.group, "entry": job.entry})
            confirmed.append(job)
    return entries, confirmed, failed


def fail(jobs, error):
    FortiGateKeyRetirement.objects.filter(pk__in=[job.pk for job in jobs]).update(
        status=FortiGateKeyRetirement.Status.FAILED, error=error[:240],
    )


@transaction.atomic
def process_one():
    pending = FortiGateKeyRetirement.objects.filter(status=FortiGateKeyRetirement.Status.QUEUED)
    first = pending.order_by("pk").first()
    if first is None:
        return False
    target = FortiGate.objects.select_for_update().get(pk=first.target_id)
    jobs = list(pending.filter(**scope(first)).select_for_update().order_by("pk")[:BATCH_SIZE])
    if not jobs:
        return False

    if (target.origin, target.vdom) != (first.origin, first.vdom):
        fail(jobs, "The FortiGate address or VDOM changed. Restore the recorded connection before retrying.")
        return True

    deployed_target = copy(target)
    deployed_target.profile = first.profile
    try:
        before = profile_request(deployed_target, include_key_names=True)
        entries, confirmed, failed = removal_entries(deployed_target, before, jobs)
        fail(failed, "The FortiGate entry no longer matches the recorded ownership, VLAN, or revision.")
        if entries:
            with fortigate_access(deployed_target) as (token, ca_path):
                remove_keys_from_profile(
                    target.origin, target.vdom, token, ca_path, first.profile,
                    [(entry["group"], entry["entry"]) for entry in entries],
                    skip_certificate_validation=target.skip_certificate_validation,
                )
            after = profile_request(deployed_target, include_key_names=True)
            verify_removals(deployed_target, before, after, entries)
    except (DiscoveryError, ProvisioningCheckError) as error:
        fail(jobs, str(error))
    else:
        FortiGateKeyRemoval.objects.bulk_create([
            FortiGateKeyRemoval(**scope(job), group=job.group, entry=job.entry, vlan=job.vlan, operator=job.operator)
            for job in confirmed
        ])
        FortiGateKeyRetirement.objects.filter(pk__in=[job.pk for job in confirmed]).delete()
        if confirmed and target.profile == first.profile:
            queue_profiles(policies_for(target))
    return True
