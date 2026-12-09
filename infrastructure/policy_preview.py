from collections import defaultdict
from dataclasses import dataclass

from credentials.models import KeyClientLimit, LocalPsk, RemotePsk

from .eligibility import Person
from .key_schedules import schedule_matches, stored_names
from .models import DeploymentPolicy
from .provisioning import (
    describe_client_limit, effective_constraints, effective_schedule, key_identity, placements_for_policy, profile_groups,
)


@dataclass(frozen=True)
class PolicyChange:
    person: Person
    action: str
    reason: str
    group: str = ""
    entry: str = ""
    client_limit: str = ""
    override: bool = False
    create_group: bool = False
    managed: bool = False
    management_action: str = ""
    management_approval: str = ""
    policy: DeploymentPolicy | None = None
    psk_schedule: str = ""
    schedule_changed: bool = False


def policy_credentials(policy):
    fields = ["client_limit_mode", "max_key_clients", "psk_schedule"]
    if policy.local_group_id:
        keys = LocalPsk.objects.filter(identity__groups=policy.local_group_id).only("identity_id", "revision", "constraints_revision", *fields)
        return {key.identity_id: key for key in keys}
    keys = RemotePsk.objects.filter(
        connection_id=policy.remote_group.connection_id,
        external_id__in=policy.remote_group.members.values("identity__external_id"),
    ).only("external_id", "revision", "constraints_revision", *fields)
    return {key.external_id: key for key in keys}


def preview_policy(target, policy, eligibility, credentials, inventory, *, placement_groups=None):
    groups = profile_groups(target, inventory)
    by_name = defaultdict(list)
    by_suffix = defaultdict(list)
    for group in groups:
        for entry in group["key_names"]:
            indexed = (group, entry)
            name = entry.casefold()
            by_name[name].append(indexed)
            if name.startswith("taco-"):
                by_suffix[name.rsplit("-", 1)[-1]].append(indexed)

    pending = []
    changes = {}
    for row in eligibility:
        person = row.person
        if policy not in row.matches:
            continue
        credential = credentials.get(person.local_id if person.local_id is not None else person.external_id)
        if row.winner != policy:
            reason = "Priority conflict." if row.winner is None else f"{row.winner.name} has higher priority."
            changes[person.key_reference] = PolicyChange(person, "Blocked", reason)
        elif row.status == "Local user disabled":
            changes[person.key_reference] = PolicyChange(person, "Blocked", "The local user is disabled.")
        elif row.status not in {"Local PSK available", "Remote PSK available"}:
            reason = "The user needs a Wi-Fi key." if row.status in {"Needs a PSK", "Remote PSK issuance pending"} else f"{row.status}."
            changes[person.key_reference] = PolicyChange(person, "Blocked", reason)
        elif person.local_id is not None and credential is None:
            changes[person.key_reference] = PolicyChange(person, "Blocked", "The user needs a Wi-Fi key.")
        else:
            schedule = effective_schedule(policy, credential)
            if schedule and schedule not in target.schedule_inventory:
                changes[person.key_reference] = PolicyChange(
                    person, "Blocked", f'FortiGate schedule "{schedule}" is unavailable. Scan schedules or change the override.',
                    psk_schedule=schedule,
                )
                continue
            entry, legacy, suffix = key_identity(target, person)
            mode, maximum, override = effective_constraints(policy, credential)
            label = describe_client_limit(mode, maximum)
            candidates = by_name.get(legacy, []) + by_suffix[suffix]
            if candidates:
                changes[person.key_reference] = review_existing(
                    person, candidates, policy.vlan, mode, maximum, label, override, schedule,
                )
            else:
                pending.append((person, entry, label, override, schedule))

    # Allocate the batch in one pass so all users share the same available capacity.
    pending.sort(key=lambda item: item[0].key_reference)
    placement = placements_for_policy(
        groups if placement_groups is None else placement_groups, policy, requested=len(pending),
    )
    slots = (group for group in placement.groups for _ in range(group.add))
    for (person, entry, label, override, schedule), group in zip(pending, slots):
        reason = "Create this MPSK group and add the key." if group.create else "Add to an approved existing group."
        changes[person.key_reference] = PolicyChange(
            person, "Add", reason, group.name, entry, label, override, create_group=group.create, psk_schedule=schedule or "Always",
        )
    for person, entry, label, override, schedule in pending:
        if person.key_reference not in changes:
            changes[person.key_reference] = PolicyChange(
                person, "Blocked", "No available slot within the policy’s VLAN and capacity limits.",
                entry=entry, client_limit=label, override=override, psk_schedule=schedule or "Always",
            )
    return [changes[row.person.key_reference] for row in eligibility if policy in row.matches]


def preview_profile(target, policies, eligibility, inventory):
    """Allocate additions in policy priority order against shared profile capacity."""
    groups = {group["name"]: dict(group) for group in profile_groups(target, inventory)}
    winners = defaultdict(list)
    for row in eligibility:
        if row.winner is not None:
            winners[row.winner.pk].append(row)

    for policy in sorted(policies, key=lambda item: (item.priority, item.name, item.pk)):
        credentials = policy_credentials(policy)
        plan = preview_policy(
            target, policy, winners[policy.pk], credentials, inventory, placement_groups=groups.values(),
        )
        for change in plan:
            if change.action == "Add":
                # Reserve new groups without treating them as approved existing groups.
                group = groups.setdefault(change.group, {"name": change.group, "vlan": None, "key_count": 0})
                group["key_count"] += 1
        yield policy, plan, credentials


def review_existing(person, matches, vlan, mode, maximum, label, override, schedule):
    if len(matches) != 1:
        return PolicyChange(person, "Blocked", "Several FortiGate entries match this user.")
    group, entry = matches[0]
    actual = group.get("key_client_limits", {}).get(entry, {})
    current_schedules = stored_names(group, entry)
    schedule_changed = not schedule_matches(group, entry, schedule)
    if group["vlan"] != vlan:
        action, reason = "Blocked", "The matching entry is on a different VLAN."
    elif not actual.get("mode") or (actual["mode"] == KeyClientLimit.SPECIFIED and actual.get("maximum") is None):
        action, reason = "Blocked", "FortiGate did not report the current client limit."
    elif schedule_changed:
        current = ", ".join(current_schedules) or "Always"
        action, reason = "Update", f"Current Wi-Fi schedule is {current}. Review the change to {schedule or 'Always'}."
    elif actual["mode"] != mode or (mode == KeyClientLimit.SPECIFIED and actual["maximum"] != maximum):
        current = describe_client_limit(actual["mode"], actual.get("maximum"))
        action, reason = "Update", f"Current limit is {current}. Confirm ownership before changing this entry."
    else:
        action, reason = "No change", "The matching entry’s VLAN and client limit already match."
    return PolicyChange(
        person, action, reason, group["name"], entry, label, override,
        psk_schedule=schedule or "Always", schedule_changed=schedule_changed,
    )
