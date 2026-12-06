import hashlib
import json
from dataclasses import dataclass

from django.core import signing
from django.db import transaction

from . import ownership, remote_removal
from .models import FortiGate, FortiGateKeyPlacement, FortiGatePreviewSchedule, FortiGateRemovalThreshold
from .provisioning import profile_groups


SALT = "infrastructure.large-fortigate-removal"


@dataclass(frozen=True)
class Review:
    changes: list
    entries: list
    managed: int
    limit: int
    percent: int
    held: bool

    @property
    def removal_percent(self):
        return 100 * len(self.entries) / self.managed if self.managed else 0


def thresholds(target):
    return FortiGateRemovalThreshold.objects.filter(**ownership.scope(target)).first() or FortiGateRemovalThreshold()


@transaction.atomic
def remember_hold(target, placement_ids):
    profile_scope = ownership.scope(target)
    if not FortiGate.objects.select_for_update().filter(
        pk=target.pk, origin=target.origin, vdom=target.vdom, profile=target.profile,
    ).exists():
        return
    schedule, _ = FortiGatePreviewSchedule.objects.select_for_update().get_or_create(**profile_scope)
    held = set(schedule.auto_held_placements)
    if not set(placement_ids).issubset(held):
        schedule.auto_held_placements = sorted(held.union(placement_ids))
        schedule.save(update_fields=["auto_held_placements"])


def review(target, policies, eligibility, inventory, operator):
    changes, entries = [], []
    for policy in policies:
        for change, entry in remote_removal.candidates(target, policy, eligibility, inventory):
            if operator is not None:
                change = remote_removal.sign_proposal(change, entry, operator)
                entry = {**entry, "operator": str(operator.pk)}
            changes.append(change)
            entries.append(entry)
    entries.sort(key=lambda entry: entry["placement"])
    bounds = thresholds(target)
    if not entries or bounds.unlimited:
        return Review(changes, entries, 0, bounds.max_removals, bounds.max_percent, False)
    live = {
        (group["name"], entry, group["vlan"])
        for group in profile_groups(target, inventory) for entry in group["key_names"]
    }
    managed = sum(
        location in live for location in FortiGateKeyPlacement.objects.filter(
            **ownership.scope(target),
        ).values_list("group", "entry", "vlan")
    )
    held = len(entries) > bounds.max_removals or len(entries) * 100 > managed * bounds.max_percent
    return Review(changes, entries, managed, bounds.max_removals, bounds.max_percent, held)


def digest(target, review, inventory, operator):
    payload = {
        "operator": str(operator.pk), "target": str(target.pk), "profile": target.profile,
        "managed": review.managed, "limit": review.limit, "percent": review.percent,
        "entries": review.entries, "inventory": profile_groups(target, inventory),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def approval(target, review, inventory, operator):
    return signing.dumps(digest(target, review, inventory, operator), salt=SALT)


def approved(token, target, review, inventory, operator):
    try:
        value = signing.loads(token, salt=SALT, max_age=600)
    except signing.BadSignature:
        return False
    return review.held and value == digest(target, review, inventory, operator)
