from copy import deepcopy
from dataclasses import replace

from django.core import signing

from .key_schedules import schedule_matches, set_entry_schedule, stored_names
from .models import FortiGateKeyPlacement
from .provisioning import ProvisioningCheckError, effective_constraints, effective_schedule, profile_groups


SALT = "infrastructure.fortigate-key-management"


def scope(target):
    return {"target": target, "origin": target.origin, "vdom": target.vdom, "profile": target.profile}


def record(target, credential, group, entry, vlan, operator, *, remote=False, policy=None, deployed_revision=None):
    owner_field = "remote_key" if remote else "local_key"
    location = {**scope(target), "group": group, "entry": entry}
    placement = FortiGateKeyPlacement.objects.filter(**location).first()
    if placement:
        if getattr(placement, f"{owner_field}_id") != credential.pk or placement.vlan != vlan:
            raise ProvisioningCheckError("The recorded FortiGate entry already belongs to a different key or VLAN.")
        if policy is not None and placement.policy_id is None:
            placement.policy = policy
            placement.save(update_fields=["policy", "verified_at"])
        return placement
    if FortiGateKeyPlacement.objects.filter(**scope(target), **{owner_field: credential}).exists():
        raise ProvisioningCheckError("This key already has a recorded placement on the profile.")
    return FortiGateKeyPlacement.objects.create(
        **location, **{owner_field: credential}, vlan=vlan, recorded_by=operator, policy=policy, deployed_revision=deployed_revision,
    )


def proposals(target, policy, plan, credentials, inventory, operator):
    groups = {group["name"]: group for group in profile_groups(target, inventory)}
    placements = {
        (record.group, record.entry): record
        for record in FortiGateKeyPlacement.objects.filter(**scope(target))
    }
    for change in plan:
        if change.action not in {"No change", "Update"}:
            yield change
            continue
        remote = change.person.local_id is None
        key = credentials.get(change.person.external_id if remote else change.person.local_id)
        if key is None:
            yield change
            continue
        existing = placements.get((change.group, change.entry))
        if existing and (existing.remote_key_id if remote else existing.local_key_id) != key.pk:
            yield replace(change, action="Blocked", reason="This entry is recorded for a different key.")
            continue
        if existing and existing.vlan != policy.vlan:
            yield replace(change, action="Blocked", reason="The recorded placement is on a different VLAN.")
            continue

        mode, maximum, _ = effective_constraints(policy, key)
        current = groups[change.group]["key_client_limits"][change.entry]
        action = "update" if existing and existing.policy_id else "adopt"
        if action == "update":
            if existing.deployed_revision is None and change.action != "Update":
                action = "replace"
                change = replace(change, action="Replace", reason="The deployed revision is unknown. Apply the current stored key to establish it.")
            elif not change.schedule_changed and existing.deployed_revision is not None and existing.deployed_revision != key.revision:
                action = "replace"
                change = replace(
                    change, action="Replace",
                    reason=f"Deploy stored key revision {key.revision} in place of revision {existing.deployed_revision}.",
                )
            elif change.action != "Update":
                yield replace(change, managed=True)
                continue
        if operator is None:
            yield replace(change, managed=bool(existing), management_action=action)
            continue
        data = {
            "operator": str(operator.pk), "target": str(target.pk), "origin": target.origin,
            "vdom": target.vdom, "profile": target.profile, "policy": policy.pk,
            "policy_revision": policy.updated_at.isoformat(), "kind": action,
            "group": change.group, "entry": change.entry, "vlan": policy.vlan,
            "key": key.pk, "remote": remote, "revision": key.revision, "constraints_revision": key.constraints_revision,
            "mode": mode, "maximum": maximum, "current": current,
            "deployed_revision": existing.deployed_revision if existing else None,
            "group_inventory": groups[change.group],
            **({"schedule": effective_schedule(policy, key)} if change.schedule_changed else {}),
        }
        yield replace(
            change, managed=bool(existing), management_action=action,
            management_approval=signing.dumps(data, salt=SALT),
        )


def unpack(token, target_id, operator):
    try:
        data = signing.loads(token, salt=SALT, max_age=600)
    except signing.BadSignature:
        raise ProvisioningCheckError("This key proposal expired or is invalid. Preview the policy again.") from None
    if data["operator"] != str(operator.pk) or data["target"] != str(target_id):
        raise ProvisioningCheckError("This proposal belongs to another operator or target.")
    return data


def verify_limit_change(target, before, after, proposal):
    original = {group["name"]: group for group in profile_groups(target, before)}
    observed = {group["name"]: group for group in profile_groups(target, after)}
    expected = deepcopy(original)
    entry = proposal["entry"]
    group = proposal["group"]
    desired = expected[group]["key_client_limits"][entry]
    desired["mode"] = proposal["mode"]
    if proposal["mode"] == "specified":
        desired["maximum"] = proposal["maximum"]
    elif group in observed and entry in observed[group].get("key_client_limits", {}):
        desired["maximum"] = observed[group]["key_client_limits"][entry]["maximum"]
    if "schedule" in proposal:
        schedule = proposal["schedule"]
        if group in observed and schedule_matches(observed[group], entry, schedule):
            set_entry_schedule(expected[group], entry, stored_names(observed[group], entry))
        else:
            raise ProvisioningCheckError("FortiGate did not confirm the expected Wi-Fi schedule.")
    if expected != observed:
        raise ProvisioningCheckError("FortiGate read-back did not match the exact proposed change. Review the live inventory.")



def verify_replacement(target, before, after, proposal):
    expected = deepcopy({group["name"]: group for group in profile_groups(target, before)})
    observed = {group["name"]: group for group in profile_groups(target, after)}
    expected[proposal["group"]].setdefault("key_revisions", {})[proposal["entry"]] = proposal["revision"]
    if observed != expected:
        raise ProvisioningCheckError("FortiGate did not confirm the replacement revision with the other entries intact.")
