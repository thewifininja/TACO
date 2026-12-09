from django.core import signing
from django.views.decorators.debug import sensitive_variables

from credentials import remote_psk
from credentials.models import KeyClientLimit, RemotePsk

from .key_schedules import schedule_matches, stored_names
from .provisioning import ProvisioningCheckError, effective_constraints, effective_schedule, profile_groups


SALT = "infrastructure.remote-psk-group"


def approval_data(target, policy, plan, operator, inventory, *, profile_plan=False):
    additions = [change for change in plan if change.action == "Add"]
    if not additions or any(change.action not in {"Add", "No change"} for change in plan):
        return None
    groups = {change.group for change in additions}
    operations = {change.create_group for change in additions}
    if len(groups) != 1 or len(operations) != 1:
        return None
    group = groups.pop()
    create_group = operations.pop()
    existing = next((item for item in profile_groups(target, inventory) if item["name"] == group), None)
    if not create_group and (len(additions) != 1 or existing is None or group not in policy.approved_groups):
        return None
    connection = policy.remote_group.connection
    run = remote_psk.latest_run(connection)
    if run is None:
        return None
    entries = {change.person.external_id: change.entry for change in additions}
    credentials = {
        key.external_id: key
        for key in RemotePsk.objects.filter(connection=connection, external_id__in=entries).defer("ciphertext")
    }
    if credentials.keys() != entries.keys():
        return None
    return {
        "operator": str(operator.pk), "target": str(target.pk), "origin": target.origin,
        "profile": target.profile, "vdom": target.vdom, "policy": policy.pk,
        "policy_revision": policy.updated_at.isoformat(), "vlan": policy.vlan,
        "connection": str(connection.pk), "run": run.pk, "group": group,
        "create_group": create_group, "existing": existing,
        "entries": entries,
        "revisions": {name: [key.revision, key.constraints_revision] for name, key in credentials.items()},
        "client_limits": {name: list(effective_constraints(policy, key)[:2]) for name, key in credentials.items()},
        "schedules": {name: schedule for name, key in credentials.items() if (schedule := effective_schedule(policy, key))},
        **({"profile_plan": True} if profile_plan else {}),
    }


def unpack(token, target_id, operator):
    try:
        approval = signing.loads(token, salt=SALT, max_age=600)
    except signing.BadSignature:
        raise ProvisioningCheckError("This remote proposal expired or is invalid. Preview the policy again.") from None
    if approval["operator"] != str(operator.pk) or approval["target"] != str(target_id):
        raise ProvisioningCheckError("This proposal belongs to another operator or target.")
    return approval


@sensitive_variables("keys")
def key_payload(connection, approval):
    keys = []
    for credential in RemotePsk.objects.filter(connection=connection, external_id__in=approval["entries"]).order_by("pk"):
        external_id = credential.external_id
        key = (approval["entries"][external_id], remote_psk.decrypt(credential), *approval["client_limits"][external_id])
        if external_id in approval["schedules"]:
            key += (approval["schedules"][external_id],)
        keys.append(key)
    return keys


def verify_group(inventory, profile, approval):
    groups = [group for item in inventory["profiles"] if item["name"] == profile
              for group in (item["groups"] or []) if group["name"] == approval["group"]]
    previous = approval["existing"] or {}
    entries = set(approval["entries"].values()) | set(previous.get("key_names", ()))
    if len(groups) != 1 or groups[0]["vlan"] != approval["vlan"] or set(groups[0].get("key_names") or ()) != entries:
        raise ProvisioningCheckError("FortiGate did not confirm the expected group and keys. Review live inventory before retrying.")
    limits = groups[0].get("key_client_limits", {})
    if any(name not in limits or limits[name] != value for name, value in previous.get("key_client_limits", {}).items()):
        raise ProvisioningCheckError("FortiGate reported a change to an existing key. Review live inventory.")
    if groups[0].get("key_revisions", {}) != previous.get("key_revisions", {}):
        raise ProvisioningCheckError("FortiGate reported a change to an existing key revision.")
    updated_group = groups[0]
    if any(stored_names(updated_group, name) != stored_names(previous, name) for name in previous.get("key_names", ())):
        raise ProvisioningCheckError("FortiGate reported a change to an existing key schedule.")
    for external_id, entry in approval["entries"].items():
        mode, maximum = approval["client_limits"][external_id]
        actual = limits.get(entry, {})
        if actual.get("mode") != mode or (mode == KeyClientLimit.SPECIFIED and actual.get("maximum") != maximum):
            raise ProvisioningCheckError("FortiGate did not confirm the client limit on every key. Review live inventory.")
        schedule = approval.get("schedules", {}).get(external_id)
        if not schedule_matches(updated_group, entry, schedule):
            raise ProvisioningCheckError("FortiGate did not confirm the expected schedule on every key.")
