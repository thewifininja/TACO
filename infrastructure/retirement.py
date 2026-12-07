import re
from copy import copy

from django.db import transaction

from credentials.models import PskDelivery

from .fortigate import DiscoveryError, delete_mpsk_key, remove_keys_from_profile
from .models import FortiGate, FortiGateKeyPlacement, FortiGateKeyRemoval, FortiGateKeyRetirement
from .profile import fortigate_access, policies_for, profile_request
from .provisioning import ProvisioningCheckError, profile_groups
from .preview_events import queue_profiles
from .remote_removal import verify_removals


BATCH_SIZE = 100
SCOPE = ("target_id", "origin", "vdom", "profile")
LOCATION = (*SCOPE, "group", "entry")
TACO_ENTRY_NAME = re.compile(r"taco-[a-z0-9_-]{1,17}-[0-9a-f]{12}")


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
            failed.append((job, "Another active placement now owns this FortiGate entry."))
        elif not matches:
            confirmed.append(job)
        elif group["name"] != job.group or matches != [job.entry] or group["vlan"] != job.vlan:
            failed.append((job, "The FortiGate group, entry name, or VLAN differs from the recorded placement."))
        else:
            revision = group.get("key_revisions", {}).get(job.entry)
            legacy_name = re.fullmatch(rf"taco-{target.pk.hex[:12]}-[0-9a-f]+", job.entry)
            # Initial provisioning records the revision in TACO without writing a FortiGate comment.
            marker_optional = revision is None and (TACO_ENTRY_NAME.fullmatch(job.entry) or legacy_name)
            if job.deployed_revision is not None and revision != job.deployed_revision and not marker_optional:
                failed.append((job, "The FortiGate revision marker is missing or differs from the recorded revision."))
                continue
            entries.append({"group": job.group, "entry": job.entry})
            confirmed.append(job)
    return entries, confirmed, failed


def fail(jobs, error):
    FortiGateKeyRetirement.objects.filter(pk__in=[job.pk for job in jobs]).update(
        status=FortiGateKeyRetirement.Status.FAILED, error=error[:240],
    )


def remaining_entries(target, before, observed, entries):
    live = {(group["name"], name) for group in profile_groups(target, observed) for name in group["key_names"]}
    removed, remaining = [], []
    for entry in entries:
        destination = remaining if (entry["group"], entry["entry"]) in live else removed
        destination.append(entry)
    verify_removals(target, before, observed, removed, allow_pruned_empty_groups=True)
    return remaining


def remove_entries(target, before, entries):
    locations = [(entry["group"], entry["entry"]) for entry in entries]
    options = {"skip_certificate_validation": target.skip_certificate_validation}
    errors = {}
    with fortigate_access(target) as (token, ca_path):
        try:
            remove_keys_from_profile(target.origin, target.vdom, token, ca_path, target.profile, locations, **options)
        except DiscoveryError as error:
            if "HTTP 500" not in str(error):
                raise
            observed = profile_request(target, include_key_names=True)
            remaining = remaining_entries(target, before, observed, entries)
            if not remaining:
                return {}
            for item in remaining:
                location = (item["group"], item["entry"])
                try:
                    delete_mpsk_key(target.origin, target.vdom, token, ca_path, target.profile, *location, **options)
                except DiscoveryError as error:
                    errors[location] = str(error)
    after = profile_request(target, include_key_names=True)
    remaining = remaining_entries(target, before, after, entries)
    return {
        (item["group"], item["entry"]): errors.get((item["group"], item["entry"]), "FortiGate still reports this key entry.")
        for item in remaining
    }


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
        for job, error in failed:
            fail([job], error)
        if entries:
            remaining = remove_entries(deployed_target, before, entries)
            for job in confirmed:
                if error := remaining.get((job.group, job.entry)):
                    fail([job], error)
            confirmed = [job for job in confirmed if (job.group, job.entry) not in remaining]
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
