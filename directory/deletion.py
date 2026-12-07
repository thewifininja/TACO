from hashlib import sha256
from uuid import UUID

from django.contrib import messages
from django.core import signing
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse

from accounts.activity import record_activity
from credentials.models import LocalPsk, PskDelivery, RemotePsk, RemotePskChange, RemotePskReveal
from infrastructure import retirement
from infrastructure.models import DeploymentPolicy, FortiGate, FortiGateKeyPlacement
from infrastructure.preview_events import active_policies, queue_profiles

from .models import DirectoryConnection, RemoteGroupMember, RemoteUserExclusion, SyncRun
from .retention import DELETE_BATCH_SIZE


APPROVAL_SALT = "directory.confirm-deletion"


def local_placements(identity):
    return FortiGateKeyPlacement.objects.filter(local_key__identity=identity)


def delete_local(identity):
    groups = list(identity.groups.values_list("pk", flat=True))
    key = LocalPsk.objects.filter(identity=identity).only("pk").first()
    if key:
        key.events.all().delete()
        key.delete()
    identity.delete()
    queue_profiles(active_policies().filter(local_group_id__in=groups))


def source_policies(connection):
    return DeploymentPolicy.objects.filter(remote_group__connection=connection)


def source_placements(connection):
    return FortiGateKeyPlacement.objects.filter(
        Q(remote_key__connection=connection) | Q(policy__remote_group__connection=connection),
    )


def delete_remote_keys(keys):
    while batch := list(keys.order_by("pk").values_list("pk", flat=True)[:DELETE_BATCH_SIZE]):
        RemotePskReveal.objects.filter(credential_id__in=batch).delete()
        RemotePskChange.objects.filter(credential_id__in=batch).delete()
        PskDelivery.objects.filter(first_remote_key_id__in=batch, status__in=[
            PskDelivery.Status.QUEUED, PskDelivery.Status.SENDING,
        ]).update(status=PskDelivery.Status.CANCELED)
        keys.filter(pk__in=batch).delete()


def delete_source(connection):
    connection.user_groups.all().delete()
    delete_remote_keys(RemotePsk.objects.filter(connection=connection))
    RemoteUserExclusion.objects.filter(source=connection.source).delete()
    runs = SyncRun.objects.filter(source=connection.source)
    for run in runs.iterator(chunk_size=DELETE_BATCH_SIZE):
        identities = run.identities.all()
        while batch := list(identities.order_by("pk").values_list("pk", flat=True)[:DELETE_BATCH_SIZE]):
            identities.filter(pk__in=batch).delete()
        run.delete()
    connection.delete()


def remote_keys(identity):
    connection = source_connection_id(identity.run.source)
    return RemotePsk.objects.filter(connection_id=connection, external_id=identity.external_id) if connection else RemotePsk.objects.none()


def source_connection_id(source):
    try:
        return UUID(hex=source)
    except ValueError:
        return None


def remote_placements(identity):
    return FortiGateKeyPlacement.objects.filter(remote_key__in=remote_keys(identity))


def delete_remote(identity):
    source = identity.run.source
    RemoteUserExclusion.objects.create(source=source, external_id=identity.external_id)
    if connection := source_connection_id(source):
        memberships = RemoteGroupMember.objects.filter(
            group__connection_id=connection, identity__external_id=identity.external_id,
        )
        queue_profiles(active_policies().filter(remote_group_id__in=memberships.values("group_id")))
        memberships.delete()
    delete_remote_keys(remote_keys(identity))


def approval_digest(label, pk, operator, placements, policies):
    digest = sha256(repr((label, str(pk), operator.pk)).encode())
    for rows in (placements, policies):
        for row in rows.order_by("pk").values_list("pk", "updated_at" if rows.model == DeploymentPolicy else "verified_at").iterator():
            digest.update(repr(row).encode())
        digest.update(b"|")
    return digest.hexdigest()


def confirm(request, *, queryset, pk, label, subject, description, destination, delete,
            cancel_url=None, edit_route=None, placements=None, policies=None, source_id=None):
    issues = []
    with transaction.atomic():
        posted = request.method == "POST"
        if posted:
            # Infrastructure writes lock the target before directory records.
            list(FortiGate.objects.order_by("pk").select_for_update().values_list("pk", flat=True))
            if source_id:
                get_object_or_404(DirectoryConnection.objects.select_for_update().only("pk"), pk=source_id)
        record = get_object_or_404(queryset.select_for_update(of=("self",)) if posted else queryset, pk=pk)
        name = getattr(record, subject)
        if callable(cancel_url):
            cancel_url = cancel_url(record)
        if callable(destination):
            destination = destination(record)
        policy_rows = policies(record) if policies else DeploymentPolicy.objects.none()
        placement_rows = placements(record) if placements else FortiGateKeyPlacement.objects.filter(policy__in=policy_rows)
        count = placement_rows.count()
        policy_count = policy_rows.count()
        digest = approval_digest(label, pk, request.user, placement_rows, policy_rows)
        if posted:
            try:
                approved = signing.loads(request.POST.get("approval", ""), salt=APPROVAL_SALT, max_age=1800)
            except signing.BadSignature:
                approved = None
            if approved != digest:
                issues.append("The confirmation expired or the deployment changed. Review the current plan and confirm again.")
            else:
                try:
                    with transaction.atomic():
                        retirement.enqueue(placement_rows, request.user)
                        policy_rows.delete()
                        delete(record)
                        record_activity(request.user, f"{label.capitalize()} deleted", name, administrator_only=True)
                except IntegrityError:
                    issues.append("A related record changed during deletion. Review the current plan and try again.")
                else:
                    messages.success(request, f"{label.capitalize()} deleted.")
                    if count:
                        messages.info(request, f"Queued retirement of {count} FortiGate key placements. Check the Dashboard for failures.")
                    return redirect(destination)

    return render(request, "directory/confirm_delete.html", {
        "label": label, "name": name, "description": description, "issues": issues, "placement_count": count,
        "policy_count": policy_count, "approval": signing.dumps(digest, salt=APPROVAL_SALT),
        "cancel_url": cancel_url or reverse(edit_route, args=[pk]),
        "retirement_scopes": placement_rows.order_by("target__name", "vdom", "profile").values_list(
            "target__name", "vdom", "profile",
        ).distinct()[:12],
    }, status=409 if posted and issues else 200)
