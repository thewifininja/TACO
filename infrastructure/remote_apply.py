from django.core import signing
from django.views.decorators.debug import sensitive_variables

from credentials import remote_psk
from credentials.models import KeyClientLimit, RemotePsk

from .provisioning import ProvisioningCheckError, effective_constraints


SALT = "infrastructure.remote-psk-group"


def approval_data(target, policy, plan, operator):
    if not plan or any(change.action != "Add" or not change.create_group for change in plan):
        return None
    groups = {change.group for change in plan}
    if len(groups) != 1:
        return None
    connection = policy.remote_group.connection
    run = remote_psk.latest_run(connection)
    if run is None:
        return None
    entries = {change.person.external_id: change.entry for change in plan}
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
        "connection": str(connection.pk), "run": run.pk, "group": groups.pop(),
        "entries": entries,
        "revisions": {name: [key.revision, key.constraints_revision] for name, key in credentials.items()},
        "client_limits": {name: list(effective_constraints(policy, key)[:2]) for name, key in credentials.items()},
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
        keys.append((
            approval["entries"][credential.external_id], remote_psk.decrypt(credential),
            *approval["client_limits"][credential.external_id],
        ))
    return keys


def verify_group(inventory, profile, approval):
    groups = [group for item in inventory["profiles"] if item["name"] == profile
              for group in (item["groups"] or []) if group["name"] == approval["group"]]
    entries = set(approval["entries"].values())
    if len(groups) != 1 or groups[0]["vlan"] != approval["vlan"] or set(groups[0].get("key_names") or ()) != entries:
        raise ProvisioningCheckError("FortiGate did not confirm the expected group and keys. Review live inventory before retrying.")
    limits = groups[0].get("key_client_limits", {})
    for external_id, entry in approval["entries"].items():
        mode, maximum = approval["client_limits"][external_id]
        actual = limits.get(entry, {})
        if actual.get("mode") != mode or (mode == KeyClientLimit.SPECIFIED and actual.get("maximum") != maximum):
            raise ProvisioningCheckError("FortiGate did not confirm the client limit on every key. Review live inventory.")
