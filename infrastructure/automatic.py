import logging
from collections import defaultdict
from uuid import uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.db import OperationalError, transaction
from django.db.models import F, Q, Value
from django.db.models.functions import Coalesce
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from accounts.activity import record_activity
from credentials import delivery, psk, remote_psk, replacement_email
from credentials.models import LocalPsk, RemotePsk
from directory.membership import application_is_current
from directory.models import DirectoryConnection, LocalIdentity, RemoteUserGroup, SyncRun

from . import fortigate, ownership, remote_apply, remote_removal, removal_guard
from .eligibility import evaluate_policies
from .models import FortiGate, FortiGateKeyPlacement, FortiGateKeyRemoval, FortiGateKeyReplacement, FortiGatePreviewSchedule
from .policy_preview import preview_profile
from .profile import fortigate_access, policies_for, profile_request
from .provisioning import ProvisioningCheckError, effective_constraints, profile_groups


logger = logging.getLogger(__name__)
SCRIPT_BATCH_SIZE = 200


@transaction.atomic
def claim():
    schedule = FortiGatePreviewSchedule.objects.select_for_update(skip_locked=True, of=("self",)).filter(
        Q(auto_apply=True) | Q(auto_replace=True), auto_pending_at__lte=timezone.now(), auto_claim__isnull=True, auto_issue="",
        origin=F("target__origin"), vdom=F("target__vdom"), profile=F("target__profile"),
    ).order_by("auto_pending_at", "pk").first()
    if schedule is not None:
        schedule.auto_claim = uuid4()
        schedule.auto_started_at = timezone.now()
        schedule.auto_pending_at = None
        schedule.save(update_fields=["auto_claim", "auto_started_at", "auto_pending_at"])
    return schedule


def ready_remote_groups(policies):
    groups = {policy.remote_group_id: policy.remote_group for policy in policies if policy.remote_group_id}
    connection_ids = {group.connection_id for group in groups.values()}
    connections = DirectoryConnection.objects.filter(pk__in=connection_ids).order_by("pk").select_for_update().defer("encrypted_key")
    latest = {connection.pk: remote_psk.latest_run(connection) if connection.enabled else None for connection in connections}
    locked_groups = RemoteUserGroup.objects.filter(pk__in=groups).order_by("pk").select_for_update()
    ready = set()
    for group in locked_groups:
        snapshot = latest[group.connection_id]
        application = group.applications.select_related("snapshot").order_by("-pk").first()
        if snapshot and snapshot.status == SyncRun.Status.SUCCEEDED and application_is_current(
            application, getattr(group, "rule", None), snapshot,
        ):
            ready.add(group.pk)
    return ready


def writable_changes(target, policies, rows, inventory, *, remote_changes, managed_replacements, ready_groups):
    placements = {
        (bool(placement.remote_key_id), placement.remote_key_id or placement.local_key_id): placement
        for placement in FortiGateKeyPlacement.objects.filter(**ownership.scope(target))
    }
    live_groups = {group["name"]: group for group in profile_groups(target, inventory)}
    groups = defaultdict(list)
    edits = []
    for policy, changes, credentials in preview_profile(target, policies, rows, inventory):
        remote = bool(policy.remote_group_id)
        if (remote and policy.remote_group_id not in ready_groups) or (not remote and not managed_replacements):
            continue
        for change in changes:
            credential = credentials.get(change.person.external_id if remote else change.person.local_id)
            if credential is None:
                continue
            placement = placements.get((remote, credential.pk))
            if remote and remote_changes and change.action == "Add" and placement is None:
                groups[(policy.pk, change.group, change.create_group)].append((credential, change.entry))
            elif (
                change.action in {"No change", "Update"} and placement and placement.policy_id == policy.pk
                and placement.deployed_revision is not None and placement.vlan == policy.vlan
                and (placement.group, placement.entry) == (change.group, change.entry)
            ):
                if placement.deployed_revision < credential.revision and (managed_replacements or remote_changes):
                    revision = live_groups[change.group].get("key_revisions", {}).get(change.entry)
                    if revision is None or revision == placement.deployed_revision:
                        edits.append((policy, credential, placement, "replace"))
                elif remote and remote_changes and change.action == "Update":
                    edits.append((policy, credential, placement, "update"))
    return groups, edits


@sensitive_variables("keys", "token", "cipher", "args")
def add_batch(target, policy, group, create, entries, inventory):
    if not create:
        entries = entries[:SCRIPT_BATCH_SIZE]
    secrets = RemotePsk.objects.in_bulk([credential.pk for credential, _ in entries])
    cipher = AESGCM(psk.load_key())
    keys = []
    limits = {}
    for credential, entry in entries:
        limits[credential.external_id] = list(effective_constraints(policy, credential)[:2])
        keys.append((entry, remote_psk.decrypt(secrets[credential.pk], cipher=cipher), *limits[credential.external_id]))
    before = {item["name"]: item for item in profile_groups(target, inventory)}
    with fortigate_access(target) as (token, ca_path):
        args = (target.origin, target.vdom, token, ca_path, target.profile, group)
        options = {"skip_certificate_validation": target.skip_certificate_validation}
        if create:
            fortigate.create_group_with_keys(*args, policy.vlan, keys, **options)
        else:
            fortigate.add_keys_to_group(*args, keys, **options)
    confirmed = profile_request(target, include_key_names=True)
    after = {item["name"]: item for item in profile_groups(target, confirmed)}
    if {name: item for name, item in before.items() if name != group} != {
        name: item for name, item in after.items() if name != group
    }:
        raise ProvisioningCheckError("FortiGate reported an unexpected change to another group.")
    remote_apply.verify_group(confirmed, target.profile, {
        "group": group, "vlan": policy.vlan, "existing": before.get(group),
        "entries": {credential.external_id: entry for credential, entry in entries}, "client_limits": limits,
    })
    placements = FortiGateKeyPlacement.objects.bulk_create([
        FortiGateKeyPlacement(
            **ownership.scope(target), remote_key_id=credential.pk, policy=policy,
            group=group, entry=entry, vlan=policy.vlan, deployed_revision=credential.revision,
        ) for credential, entry in entries
    ])
    replacement_email.confirm(placements)
    delivery.queue_first_deployments(policy, placements)
    if create and group not in policy.approved_groups:
        # The opt-in policy authorized creation. Reuse the verified group on later runs.
        policy.approved_groups = [*policy.approved_groups, group]
        policy.save(update_fields=["approved_groups", "updated_at"])
    record_activity(None, "Automatic FortiGate additions", target.name, detail=f"{len(entries)} keys · {group}", administrator_only=True)


@sensitive_variables("token")
def remove_batch(target, entries, inventory):
    entries = entries[:SCRIPT_BATCH_SIZE]
    with fortigate_access(target) as (token, ca_path):
        fortigate.remove_keys_from_profile(
            target.origin, target.vdom, token, ca_path, target.profile,
            [(entry["group"], entry["entry"]) for entry in entries],
            skip_certificate_validation=target.skip_certificate_validation,
        )
    remote_removal.verify_removals(target, inventory, profile_request(target, include_key_names=True), entries)
    placements = FortiGateKeyPlacement.objects.filter(pk__in=[entry["placement"] for entry in entries])
    FortiGateKeyRemoval.objects.bulk_create([
        FortiGateKeyRemoval(
            **ownership.scope(target), policy_id=placement.policy_id, remote_key_id=placement.remote_key_id,
            group=placement.group, entry=placement.entry, vlan=placement.vlan,
        ) for placement in placements
    ])
    placements.delete()
    record_activity(None, "Automatic FortiGate removals", target.name, detail=f"{len(entries)} keys · {target.profile}", administrator_only=True)


@sensitive_variables("token", "passphrase", "args")
def edit_key(target, inventory, policy, credential, placement, action):
    proposal = {"entry": placement.entry, "group": placement.group}
    with fortigate_access(target) as (token, ca_path):
        args = (target.origin, target.vdom, token, ca_path, target.profile, placement.group, placement.entry)
        options = {"skip_certificate_validation": target.skip_certificate_validation}
        if action == "replace":
            proposal["revision"] = credential.revision
            if placement.remote_key_id:
                passphrase = remote_psk.decrypt(RemotePsk.objects.get(pk=credential.pk))
            else:
                passphrase = psk.decrypt_local(credential)
            fortigate.replace_key_passphrase(*args, passphrase, credential.revision, **options)
        else:
            mode, maximum, _ = effective_constraints(policy, credential)
            proposal.update(mode=mode, maximum=maximum)
            fortigate.update_key_client_limit(*args, mode, maximum, **options)
    confirmed = profile_request(target, include_key_names=True)
    if action == "replace":
        ownership.verify_replacement(target, inventory, confirmed, proposal)
        placement.deployed_revision = credential.revision
        placement.save(update_fields=["deployed_revision", "verified_at"])
        FortiGateKeyReplacement.objects.create(
            target=target, policy=policy, profile=target.profile, group=placement.group,
            entry=placement.entry, revision=credential.revision,
        )
        replacement_email.confirm([placement])
        record_activity(None, "Automatic FortiGate replacement", target.name, detail=placement.entry, administrator_only=True)
    else:
        ownership.verify_limit_change(target, inventory, confirmed, proposal)
        record_activity(None, "Automatic FortiGate client-limit update", target.name, detail=placement.entry, administrator_only=True)


def lock_local_replacement(target, policy, credential, placement):
    identity = LocalIdentity.objects.select_for_update().filter(pk=credential.identity_id, enabled=True).first()
    if identity is None:
        return None
    matches = list(policies_for(target).filter(local_group__identities=identity).order_by("priority", "pk")[:2])
    if not matches or matches[0] != policy or len(matches) == 2 and matches[1].priority == policy.priority:
        return None
    return LocalPsk.objects.filter(pk=credential.pk, revision__gt=placement.deployed_revision).first()


def apply_next(target, schedule, policies, ready_groups, *, remote_changes):
    inventory = profile_request(target, include_key_names=True)
    rows = evaluate_policies(policies)
    if remote_changes:
        removals = removal_guard.review(target, policies, rows, inventory, None)
        if removals.held:
            schedule.auto_held_placements = [entry["placement"] for entry in removals.entries]
        else:
            still_pending = {entry["placement"] for entry in removals.entries}
            schedule.auto_held_placements = [pk for pk in schedule.auto_held_placements if pk in still_pending]
        if removals.entries and not schedule.auto_held_placements:
            remove_batch(target, removals.entries, inventory)
            return True
    groups, edits = writable_changes(
        target, policies, rows, inventory, remote_changes=remote_changes,
        managed_replacements=schedule.auto_replace, ready_groups=ready_groups,
    )
    if groups:
        (policy_id, group, create), entries = next(iter(groups.items()))
        policy = next(policy for policy in policies if policy.pk == policy_id)
        add_batch(target, policy, group, create, entries, inventory)
        return True
    for policy, credential, placement, action in edits:
        if placement.local_key_id:
            credential = lock_local_replacement(target, policy, credential, placement)
        if credential:
            edit_key(target, inventory, policy, credential, placement, action)
            return True
    return False


@transaction.atomic
def execute(claimed):
    target = FortiGate.objects.select_for_update().filter(pk=claimed.target_id).first()
    if target is None:
        return
    policies = list(policies_for(target))
    ready_groups = ready_remote_groups(policies)
    # The target lock serializes writers. Take the schedule row only after key owner locks,
    # since a concurrent key save holds the owner while queuing a preview on this schedule.
    schedules = FortiGatePreviewSchedule.objects.filter(pk=claimed.pk, auto_claim=claimed.auto_claim)
    schedule = schedules.first()
    if schedule is None:
        return
    current = (schedule.origin, schedule.vdom, schedule.profile) == (target.origin, target.vdom, target.profile)
    remote_changes = schedule.auto_apply and all(not p.remote_group_id or p.remote_group_id in ready_groups for p in policies)
    changed = current and (remote_changes or schedule.auto_replace) and apply_next(
        target, schedule, policies, ready_groups, remote_changes=remote_changes,
    )
    now = timezone.now()
    updates = {
        "auto_claim": None, "auto_started_at": None, "auto_pending_at": now if changed else None,
        "auto_held_placements": schedule.auto_held_placements, "auto_dirty": changed or (schedule.auto_dirty and not current),
    }
    if not changed and schedule.auto_dirty and current:
        updates["change_pending_at"] = Coalesce("change_pending_at", Value(now))
    schedules.update(**updates)


def process_one():
    claimed = claim()
    if claimed is None:
        return False
    try:
        execute(claimed)
    except OperationalError:
        raise
    except Exception as error:
        logger.warning("Automatic FortiGate apply %s needs review (%s)", claimed.pk, type(error).__name__)
        message = "Check live inventory before resuming automatic applies."
        if isinstance(error, (fortigate.DiscoveryError, ProvisioningCheckError, psk.PskError)):
            message = f"{error} {message}"[:255]
        with transaction.atomic():
            updated = FortiGatePreviewSchedule.objects.filter(pk=claimed.pk, auto_claim=claimed.auto_claim).update(
                auto_issue=message, auto_claim=None, auto_started_at=None,
            )
            if updated:
                record_activity(
                    None, "Automatic FortiGate apply paused", claimed.target.name, detail=claimed.profile,
                    administrator_only=True, status="failed",
                )
    return True
