from django.contrib import messages
from django.db import IntegrityError, transaction
from django.db.models.deletion import ProtectedError
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse

from accounts.activity import record_activity
from credentials.models import LocalPsk, PskDelivery, RemotePsk, RemotePskChange, RemotePskReveal
from infrastructure.models import DeploymentPolicy, FortiGateKeyPlacement, FortiGateKeyRemoval
from infrastructure.preview_events import active_policies, queue_profiles

from .models import SyncRun
from .retention import DELETE_BATCH_SIZE


def local_blockers(identity):
    if FortiGateKeyPlacement.objects.filter(local_key__identity=identity).exists():
        yield "TACO still tracks this user's Wi-Fi key on a FortiGate. Its placement must be retired before the user can be deleted."


def delete_local(identity):
    groups = list(identity.groups.values_list("pk", flat=True))
    key = LocalPsk.objects.filter(identity=identity).only("pk").first()
    if key:
        key.events.all().delete()
        key.delete()
    identity.delete()
    queue_profiles(active_policies().filter(local_group_id__in=groups))


def source_blockers(connection):
    if SyncRun.objects.filter(source=connection.source, status=SyncRun.Status.RUNNING).exists():
        yield "A directory sync is running. Wait for it to finish and try again."
    if DeploymentPolicy.objects.filter(remote_group__connection=connection).exists():
        yield "A FortiGate deployment policy uses a group from this source. Update the policy before deleting the source."
    if FortiGateKeyPlacement.objects.filter(remote_key__connection=connection).exists():
        yield "TACO still tracks Wi-Fi keys from this source on a FortiGate. Their placements must be retired first."
    if (FortiGateKeyRemoval.objects.filter(remote_key__connection=connection).exists()
            or PskDelivery.objects.filter(first_remote_key__connection=connection).exists()):
        yield "This source is linked to retained FortiGate removal or key delivery records. You can disable the source in its settings."


def delete_source(connection):
    connection.user_groups.all().delete()
    keys = RemotePsk.objects.filter(connection=connection)
    while batch := list(keys.order_by("pk").values_list("pk", flat=True)[:DELETE_BATCH_SIZE]):
        RemotePskReveal.objects.filter(credential_id__in=batch).delete()
        RemotePskChange.objects.filter(credential_id__in=batch).delete()
        keys.filter(pk__in=batch).delete()

    runs = SyncRun.objects.filter(source=connection.source)
    for run in runs.iterator(chunk_size=DELETE_BATCH_SIZE):
        identities = run.identities.all()
        while batch := list(identities.order_by("pk").values_list("pk", flat=True)[:DELETE_BATCH_SIZE]):
            identities.filter(pk__in=batch).delete()
        run.delete()
    connection.delete()


def confirm(request, *, queryset, pk, label, subject, description, edit_route, destination,
            blockers, delete):
    with transaction.atomic():
        posted = request.method == "POST"
        record = get_object_or_404(queryset.select_for_update() if posted else queryset, pk=pk)
        name = getattr(record, subject)
        issues = list(blockers(record))
        if posted and not issues:
            try:
                with transaction.atomic():
                    delete(record)
                    record_activity(request.user, f"{label.capitalize()} deleted", name, administrator_only=True)
            except (ProtectedError, IntegrityError):
                issues = list(blockers(queryset.get(pk=pk))) or ["A related record prevents deletion. Refresh and try again."]
            else:
                messages.success(request, f"{label.capitalize()} deleted.")
                return redirect(destination)

    return render(request, "directory/confirm_delete.html", {
        "label": label, "name": name, "description": description, "issues": issues,
        "cancel_url": reverse(edit_route, args=[pk]),
    }, status=409 if posted and issues else 200)
