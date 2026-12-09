from dataclasses import dataclass
from hashlib import sha256

from django.utils.text import slugify

from credentials.models import KeyClientLimit
from .placement import ExistingGroup, plan_placement


class ProvisioningCheckError(Exception):
    pass


@dataclass(frozen=True)
class KeyAddition:
    group: str
    entry: str
    vlan: int
    create_group: bool
    client_limit_mode: str = KeyClientLimit.DEFAULT
    max_key_clients: int | None = None
    constraints_override: bool = False
    psk_schedule: str = ""

    @property
    def client_limit_label(self):
        return describe_client_limit(self.client_limit_mode, self.max_key_clients)


def describe_client_limit(mode, maximum):
    if mode == KeyClientLimit.SPECIFIED:
        return f"{maximum} concurrent clients max"
    return KeyClientLimit(mode).label


def effective_constraints(policy, credential):
    override = credential is not None and credential.client_limit_mode is not None
    source = credential if override else policy
    return source.client_limit_mode, source.max_key_clients, override


def effective_schedule(policy, credential):
    if credential is not None and credential.psk_schedule is not None:
        return credential.psk_schedule
    return policy.psk_schedule


def key_entry_name(target_id, identity_id, username):
    # FortiOS limits the entry name to 35 characters.
    label = slugify(username)[:17].rstrip("-_") or "user"
    suffix = sha256(f"{target_id}:{identity_id}".encode("utf-8")).hexdigest()[:12]
    return f"taco-{label}-{suffix}"


def profile_groups(target, inventory):
    profiles = [profile for profile in inventory["profiles"] if profile["name"] == target.profile]
    if len(profiles) != 1:
        raise ProvisioningCheckError("The selected profile was missing or ambiguous in live inventory.")
    groups = profiles[0]["groups"]
    if groups is None:
        raise ProvisioningCheckError("FortiGate did not include the profile’s MPSK groups in its response.")
    if len({group["name"].casefold() for group in groups}) != len(groups):
        raise ProvisioningCheckError("FortiGate reported duplicate MPSK group names.")
    if any(group.get("key_names") is None for group in groups):
        raise ProvisioningCheckError("FortiGate did not return complete key names. An existing entry cannot be ruled out.")

    return groups


def key_identity(target, person):
    if person.local_id is None:
        stable_id = f"remote:{person.connection_id}:{person.external_id}"
        entry = key_entry_name(target.pk, stable_id, person.identifier.split("@", 1)[0])
        return entry, None, entry.rsplit("-", 1)[-1]
    entry = key_entry_name(target.pk, person.local_id, person.identifier)
    legacy = f"taco-{target.pk.hex[:12]}-{person.local_id:x}"
    return entry, legacy, entry.rsplit("-", 1)[-1]


def placements_for_policy(groups, policy, requested):
    return plan_placement(
        [ExistingGroup(group["name"], group["vlan"], group["key_count"]) for group in groups],
        approved_names=policy.approved_groups, vlan=policy.vlan, requested=requested,
        prefix=policy.prefix, group_limit=policy.group_limit, group_headroom=policy.group_headroom,
        max_profile_groups=policy.max_profile_groups, max_profile_keys=policy.max_profile_keys,
        allow_create=policy.allow_create and bool(policy.prefix),
    )


def plan_key_addition(target, policy, person, inventory, *, credential=None):
    schedule = effective_schedule(policy, credential)
    if schedule and schedule not in target.schedule_inventory:
        raise ProvisioningCheckError(f'FortiGate schedule "{schedule}" is unavailable. Scan schedules or change the policy or key override.')
    groups = profile_groups(target, inventory)
    entry, legacy_name, suffix = key_identity(target, person)
    existing_names = {name.casefold() for group in groups for name in group["key_names"]}
    if legacy_name in existing_names or any(
        name.startswith("taco-") and name.endswith(f"-{suffix}") for name in existing_names
    ):
        raise ProvisioningCheckError("An entry for this user already exists. Review its ownership on FortiGate.")

    placement = placements_for_policy(groups, policy, requested=1)
    if placement.unplaced:
        raise ProvisioningCheckError("No approved existing group on this VLAN has room for another key.")
    selected = placement.groups[0]
    mode, maximum, override = effective_constraints(policy, credential)
    return KeyAddition(
        group=selected.name, entry=entry, vlan=policy.vlan, create_group=selected.create,
        client_limit_mode=mode, max_key_clients=maximum,
        constraints_override=override, psk_schedule=schedule,
    )
