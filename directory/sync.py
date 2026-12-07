import logging
from datetime import timedelta
from itertools import batched
from uuid import UUID, uuid4

from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from .models import DirectoryConnection, DirectoryGroup, Identity, Membership, OrgUnit, SyncRun
from .providers import DirectoryImportError, DirectoryProvider


logger = logging.getLogger(__name__)
ACTIVE_STATES = (SyncRun.Status.QUEUED, SyncRun.Status.RUNNING)


def latest_success(source=None):
    return SyncRun.objects.filter(
        source=source or settings.DIRECTORY_SOURCE, status=SyncRun.Status.SUCCEEDED
    ).order_by("-pk").first()


def queue_sync(operator, source=None, *, scheduled=False):
    return SyncRun.objects.get_or_create(
        source=source or settings.DIRECTORY_SOURCE, status__in=ACTIVE_STATES,
        defaults={"requested_by": operator, "scheduled": scheduled},
    )


def save_snapshot(run, snapshot):
    org_units = {}
    pending = {record.id: record for record in snapshot.org_units}
    if len(pending) != len(snapshot.org_units) or sum(
        record.parent_id is None for record in pending.values()
    ) != 1:
        raise ValueError("Invalid OU hierarchy")
    while pending:
        ready = [
            record for record in pending.values()
            if record.parent_id is None or record.parent_id in org_units
        ]
        if not ready:
            raise ValueError("Unresolved OU parent")
        for record in ready:
            org_units[record.id] = OrgUnit.objects.create(
                run=run, external_id=record.id, path=record.path,
                parent=org_units.get(record.parent_id),
            )
            del pending[record.id]

    groups = DirectoryGroup.objects.bulk_create([
        DirectoryGroup(run=run, external_id=record.id, email=record.email, name=record.name)
        for record in snapshot.groups
    ])
    identities = Identity.objects.bulk_create([
        Identity(
            run=run, external_id=record.id, email=record.email, display_name=record.name,
            suspended=record.suspended, org_unit=org_units[record.ou_id],
        )
        for record in snapshot.users
    ])
    groups_by_id = {group.external_id: group for group in groups}
    identities_by_id = {identity.external_id: identity for identity in identities}
    for batch in batched(snapshot.memberships, 2000):
        Membership.objects.bulk_create([
            Membership(identity=identities_by_id[user], group=groups_by_id[group]) for user, group in batch
        ])


@transaction.atomic
def claim_sync(source=None):
    run = SyncRun.objects.select_for_update().filter(
        Q(status=SyncRun.Status.QUEUED)
        | Q(status=SyncRun.Status.RUNNING, leased_until__lte=timezone.now()),
        source=source or settings.DIRECTORY_SOURCE,
    ).order_by("pk").first()
    if run:
        run.status = SyncRun.Status.RUNNING
        run.claim_id = uuid4()
        run.leased_until = timezone.now() + timedelta(minutes=35)
        run.save(update_fields=["status", "claim_id", "leased_until"])
    return run


@transaction.atomic
def finish_sync(claim, *, snapshot=None, error=""):
    try:
        source_id = UUID(hex=claim.source)
    except ValueError:
        connection = None
    else:
        connection = DirectoryConnection.objects.select_for_update().filter(pk=source_id).first()
    run = SyncRun.objects.select_for_update().filter(pk=claim.pk, claim_id=claim.claim_id).first()
    if run is None:
        return
    previous = None
    recovered = False
    if snapshot is not None and not error:
        from .sync_changes import backfill_digest, snapshot_digest

        previous = latest_success(run.source)
        if previous is not None and not previous.content_digest:
            backfill_digest(previous)
        last_attempt = SyncRun.objects.filter(source=run.source, pk__lt=run.pk).order_by("-pk").first()
        recovered = last_attempt is not None and last_attempt.status == SyncRun.Status.FAILED
        save_snapshot(run, snapshot)
        run.content_digest = snapshot_digest(snapshot)
    run.status = SyncRun.Status.FAILED if error else SyncRun.Status.SUCCEEDED
    run.error = error
    run.finished_at = timezone.now()
    run.claim_id = None
    run.leased_until = None
    run.save(update_fields=["status", "error", "finished_at", "claim_id", "leased_until", "content_digest"])
    if run.status == SyncRun.Status.SUCCEEDED and snapshot is not None:
        if connection and connection.enabled and connection.prepare_on_sync:
            from accounts.activity import record_activity
            from credentials.psk import PskError
            from credentials.remote_psk import issue_missing
            from infrastructure.preview_events import active_policies, queue_profiles

            from .membership import MembershipError, reconcile_source_memberships

            try:
                reconciled = reconcile_source_memberships(connection, run)
                issued, _ = issue_missing(DirectoryConnection.objects.filter(pk=connection.pk), None, queue=False)
            except (MembershipError, PskError) as exc:
                raise DirectoryImportError(f"Automatic directory preparation failed. {exc}") from None
            if reconciled or issued or recovered or not previous or previous.content_digest != run.content_digest:
                queue_profiles(active_policies().filter(remote_group__connection=connection))
            if reconciled or issued:
                record_activity(
                    None, "Automatic directory preparation", connection.name,
                    detail=f"{issued} new keys issued", administrator_only=True,
                )
            return
        from .sync_changes import queue_changed_profiles

        queue_changed_profiles(run, previous, recovered=recovered)


def process_one(provider: DirectoryProvider, *, source=None):
    run = claim_sync(source)
    if run is None:
        return False
    try:
        finish_sync(run, snapshot=provider.fetch_snapshot())
    except Exception as error:
        logger.error("Directory sync %s failed (%s)", run.pk, type(error).__name__)
        message = str(error) if isinstance(error, DirectoryImportError) else "Directory import failed."
        finish_sync(run, error=message)
    return True
