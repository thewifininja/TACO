from django.db import transaction
from django.db.models import Exists, OuterRef, Q
from django.utils import timezone

from .models import DirectoryConnection, Identity, RemoteGroupMember, SyncRun


DELETE_BATCH_SIZE = 2000


@transaction.atomic
def compact_source(source_id):
    connection = DirectoryConnection.objects.select_for_update(skip_locked=True).filter(
        pk=source_id, compact_old_snapshots=True,
    ).only("pk").first()
    if connection is None:
        return False
    successful = SyncRun.objects.filter(source=connection.source, status=SyncRun.Status.SUCCEEDED).order_by("-pk")
    retained = list(successful.values_list("pk", flat=True)[:2])
    if len(retained) < 2:
        return False
    references = RemoteGroupMember.objects.filter(identity_id=OuterRef("pk"))
    unreferenced = Identity.objects.filter(~Exists(references))
    snapshot = successful.filter(pk__lt=retained[-1]).filter(
        Q(snapshot_compacted_at__isnull=True) | Exists(unreferenced.filter(run=OuterRef("pk"))),
    ).last()
    if snapshot is None:
        return False
    stale = list(unreferenced.filter(run=snapshot).order_by("pk").values_list("pk", flat=True)[:DELETE_BATCH_SIZE])
    if stale:
        Identity.objects.filter(pk__in=stale).delete()
        if snapshot.snapshot_compacted_at and not snapshot.identities.exists():
            snapshot.org_units.all().delete()
        return True

    snapshot.groups.all().delete()
    if not snapshot.identities.exists():
        snapshot.org_units.all().delete()
    snapshot.snapshot_compacted_at = timezone.now()
    snapshot.save(update_fields=["snapshot_compacted_at"])
    return True


def process_one():
    for source in DirectoryConnection.objects.filter(compact_old_snapshots=True).order_by("pk").values_list("pk", flat=True):
        if compact_source(source):
            return True
    return False
