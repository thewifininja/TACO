from dataclasses import dataclass

from django.core import signing
from django.db import transaction

from infrastructure.preview_events import active_policies, queue_profiles

from .models import DirectoryConnection, Identity, RemoteGroupApply, RemoteGroupMember, RemoteGroupRule, RemoteUserGroup, SyncRun
from .policy import evaluate
from .sync import latest_success


class MembershipError(Exception):
    pass


@dataclass(frozen=True)
class MembershipPlan:
    added: list[Identity]
    removed: list[Identity]
    kept: list[Identity]


def build_plan(group, rule, snapshot):
    selected_group = None
    org_unit = None
    if rule.source_group_id:
        selected_group = snapshot.groups.filter(external_id=rule.source_group_id).first()
    else:
        org_unit = snapshot.org_units.filter(external_id=rule.source_ou_id).first()
    if not selected_group and not org_unit:
        raise MembershipError("The rule target is missing from the latest snapshot. Review the mapping.")

    desired = {
        result.identity.external_id: result.identity
        for result in evaluate(
            snapshot, group=selected_group, org_unit=org_unit,
            include_descendants=rule.include_descendants, match_mode="all",
        )
        if result.eligible
    }
    current = {
        member.identity.external_id: member.identity
        for member in group.members.select_related("identity").order_by("identity__email", "pk")
    }
    return MembershipPlan(
        added=[identity for key, identity in desired.items() if key not in current],
        removed=[identity for key, identity in current.items() if key not in desired],
        kept=[identity for key, identity in desired.items() if key in current],
    )


def available_snapshot(connection):
    latest = SyncRun.objects.filter(source=connection.source).order_by("-pk").first()
    if not latest or latest.status != SyncRun.Status.SUCCEEDED:
        raise MembershipError("Complete a successful sync before applying membership changes.")
    if not connection.enabled:
        raise MembershipError("Enable this directory connection before applying membership changes.")
    return latest


def revision_payload(group, rule, snapshot):
    last_applied = group.applications.order_by("-pk").values_list("pk", flat=True).first()
    return [group.pk, rule.revision, snapshot.pk, last_applied]


def preview_token(payload):
    return signing.dumps(payload, salt="remote-group-membership")


def application_is_current(application, rule, snapshot):
    if not application or not rule or application.rule_revision != rule.revision:
        return False
    return application.snapshot_id == snapshot.pk or (
        bool(snapshot.content_digest) and application.snapshot.content_digest == snapshot.content_digest
    )


@transaction.atomic
def apply_preview(group, operator, token):
    connection = DirectoryConnection.objects.select_for_update().defer("encrypted_key").get(pk=group.connection_id)
    group = RemoteUserGroup.objects.select_for_update().get(pk=group.pk)
    rule = RemoteGroupRule.objects.filter(group=group).first()
    snapshot = available_snapshot(connection)
    try:
        confirmed = signing.loads(token, salt="remote-group-membership", max_age=1800)
    except signing.BadSignature:
        raise MembershipError("This preview is invalid or expired. Review the latest changes.") from None
    if not rule or confirmed != revision_payload(group, rule, snapshot):
        raise MembershipError("The mapping, sync, or membership changed. Review the latest preview.")

    plan = build_plan(group, rule, snapshot)
    last_application = group.applications.order_by("-pk").first()
    group.members.all().delete()
    RemoteGroupMember.objects.bulk_create([
        RemoteGroupMember(group=group, identity=identity) for identity in [*plan.added, *plan.kept]
    ])
    RemoteGroupApply.objects.create(
        group=group, snapshot=snapshot, rule_revision=rule.revision, operator=operator,
        added=len(plan.added), removed=len(plan.removed), kept=len(plan.kept),
    )
    if plan.added or plan.removed or not application_is_current(last_application, rule, snapshot):
        queue_profiles(active_policies().filter(remote_group=group))
    return plan


def matching_snapshot(group):
    return latest_success(group.connection.source)
