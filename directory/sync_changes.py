import json
from dataclasses import astuple
from hashlib import sha256
from uuid import UUID

from infrastructure.preview_events import active_policies, queue_profiles

from .membership import MembershipError, build_plan
from .models import Membership, RemoteUserGroup


def content_digest(org_units, groups, users, memberships):
    groups = [(key, email, name) if name else (key, email) for key, email, name in groups]
    normalized = [
        sorted(org_units, key=lambda record: record[0]), sorted(groups), sorted(users), sorted(memberships),
    ]
    return sha256(json.dumps(normalized, separators=(",", ":")).encode()).hexdigest()


def snapshot_digest(snapshot):
    return content_digest(
        map(astuple, snapshot.org_units), map(astuple, snapshot.groups), map(astuple, snapshot.users), snapshot.memberships,
    )


def backfill_digest(run):
    run.content_digest = content_digest(
        run.org_units.values_list("external_id", "path", "parent__external_id"),
        run.groups.values_list("external_id", "email", "name"),
        run.identities.values_list("external_id", "email", "display_name", "org_unit__external_id", "suspended"),
        Membership.objects.filter(identity__run=run).values_list("identity__external_id", "group__external_id"),
    )
    run.save(update_fields=["content_digest"])


def mapped_ids(group, snapshot):
    rule = getattr(group, "rule", None)
    if snapshot is None or rule is None:
        return None
    try:
        plan = build_plan(group, rule, snapshot)
    except MembershipError:
        return None
    return {identity.external_id for identity in [*plan.added, *plan.kept]}


def applied_identities(snapshot, group):
    if snapshot is None:
        return set()
    return set(snapshot.identities.filter(
        external_id__in=group.members.values("identity__external_id"),
    ).values_list("external_id", "display_name", "email", "suspended"))


def queue_changed_profiles(run, previous, *, recovered):
    if previous and previous.content_digest == run.content_digest and not recovered:
        return
    try:
        source_id = UUID(hex=run.source)
    except ValueError:
        return
    policies = active_policies().filter(remote_group__connection_id=source_id, remote_group__connection__enabled=True)
    groups = RemoteUserGroup.objects.filter(pk__in=policies.values("remote_group_id")).select_related("rule")
    changed = [
        group.pk for group in groups
        if (recovered and (getattr(group, "rule", None) or group.members.exists()))
        or applied_identities(run, group) != applied_identities(previous, group)
        or mapped_ids(group, run) != mapped_ids(group, previous)
    ]
    queue_profiles(policies.filter(remote_group_id__in=changed))
