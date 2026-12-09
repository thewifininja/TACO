from collections import Counter
from copy import deepcopy
from dataclasses import replace
from itertools import batched

from django.core import signing

from credentials.remote_psk import latest_run
from directory.membership import application_is_current
from directory.models import SyncRun

from .eligibility import Person
from .key_schedules import set_entry_schedule
from .models import FortiGateKeyPlacement
from .ownership import SALT, scope
from .policy_preview import PolicyChange
from .provisioning import ProvisioningCheckError, profile_groups


def candidates(target, policy, eligibility, inventory):
    if policy.remote_group_id is None:
        return
    mapped = policy.remote_group
    connection = mapped.connection
    run = latest_run(connection)
    if not connection.enabled or not run or run.status != SyncRun.Status.SUCCEEDED:
        return
    application = mapped.applications.order_by("-pk").first()
    rule = getattr(mapped, "rule", None)
    if not application_is_current(application, rule, run):
        return
    groups = {group["name"]: group for group in profile_groups(target, inventory)}
    names = {name: Counter(group["key_names"]) for name, group in groups.items()}
    applied = set(mapped.members.values_list("identity__external_id", flat=True))
    still_matched = {
        row.person.external_id for row in eligibility if row.person.connection_id == connection.pk
    }
    placements = FortiGateKeyPlacement.objects.filter(
        **scope(target), policy=policy, remote_key__connection=connection,
    ).select_related("remote_key").defer("remote_key__ciphertext")
    eligible = (
        placement for placement in placements.iterator(chunk_size=2000)
        if placement.remote_key.external_id not in applied and placement.remote_key.external_id not in still_matched
        and placement.group in groups and groups[placement.group]["vlan"] == placement.vlan
        and names[placement.group][placement.entry] == 1
    )
    for batch in batched(eligible, 2000):
        identities = {
            identity.external_id: identity for identity in run.identities.filter(
                external_id__in=[placement.remote_key.external_id for placement in batch],
            ).only("external_id", "display_name", "email")
        }
        for placement in batch:
            yield removal_candidate(target, policy, connection, placement, application, groups[placement.group], identities)


def removal_candidate(target, policy, connection, placement, application, group, identities):
    external_id = placement.remote_key.external_id
    identity = identities.get(external_id)
    person = Person(
        identity.display_name if identity else placement.entry, identity.email if identity else external_id,
        connection.name, "Removed from applied group", connection_id=connection.pk, external_id=external_id,
    )
    data = {
        "target": str(target.pk), "origin": target.origin,
        "profile": target.profile, "vdom": target.vdom, "policy": policy.pk,
        "policy_revision": policy.updated_at.isoformat(), "kind": "remove",
        "placement": placement.pk, "group": placement.group, "entry": placement.entry,
        "vlan": placement.vlan, "application": application.pk, "group_inventory": group,
    }
    change = PolicyChange(
        person, "Remove", "The user was removed from the applied group and has no other matching policy on this profile.",
        group=placement.group, entry=placement.entry, managed=True, management_action="remove",
        policy=policy,
    )
    return change, data


def proposals(target, policy, eligibility, inventory, operator):
    for change, data in candidates(target, policy, eligibility, inventory):
        yield sign_proposal(change, data, operator)


def sign_proposal(change, data, operator):
    return replace(change, management_approval=signing.dumps({**data, "operator": str(operator.pk)}, salt=SALT))


def verify_removals(target, before, after, approvals, *, allow_pruned_empty_groups=False):
    expected = deepcopy({group["name"]: group for group in profile_groups(target, before)})
    observed = {group["name"]: group for group in profile_groups(target, after)}
    for approved in approvals:
        group = expected[approved["group"]]
        group["key_names"].remove(approved["entry"])
        group["key_count"] -= 1
        group.get("key_client_limits", {}).pop(approved["entry"], None)
        set_entry_schedule(group, approved["entry"], [])
        revisions = group.get("key_revisions", {})
        revisions.pop(approved["entry"], None)
        if not revisions:
            group.pop("key_revisions", None)
    if allow_pruned_empty_groups:
        for name in {approved["group"] for approved in approvals}:
            if name not in observed and not expected[name]["key_names"]:
                del expected[name]
    if expected != observed:
        raise ProvisioningCheckError("FortiGate did not confirm the exact removal plan. Review live inventory.")
