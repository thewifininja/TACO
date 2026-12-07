from collections import defaultdict
from uuid import UUID

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core import signing
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from accounts.activity import record_activity
from accounts.operators import require_administrator
from infrastructure import retirement
from infrastructure.models import DeploymentPolicy, FortiGate, FortiGateKeyPlacement

from . import deletion
from .models import DirectoryConnection, Identity, LocalGroup, LocalIdentity, RemoteUserGroup


APPROVAL_SALT = "directory.confirm-bulk-deletion"
INTEGER_ID = forms.IntegerField(min_value=1, max_value=2**63 - 1)


def load_records(query, ids, *, lock=False):
    rows = query.filter(pk__in=ids).order_by("pk")
    records = list(rows.select_for_update(of=("self",)) if lock else rows)
    if len(records) != len(ids):
        raise forms.ValidationError("A selected record changed or was removed. Select the records again.")
    return records


def local_selection(values, lock):
    records = load_records(LocalIdentity.objects.all(), {INTEGER_ID.clean(value) for value in values}, lock=lock)
    placements = FortiGateKeyPlacement.objects.filter(local_key__identity__in=records)
    return records, placements, DeploymentPolicy.objects.none(), deletion.delete_local


def remote_selection(values, lock):
    ids = {INTEGER_ID.clean(value) for value in values}
    query = Identity.objects.managed().select_related("run")
    candidates = load_records(query, ids)
    sources = defaultdict(set)
    for record in candidates:
        if source_id := deletion.source_connection_id(record.run.source):
            sources[source_id].add(record.external_id)
    placements = FortiGateKeyPlacement.objects.none()
    if sources:
        load_records(DirectoryConnection.objects.only("pk"), set(sources), lock=lock)
        conditions = Q()
        for source_id, users in sources.items():
            conditions |= Q(remote_key__connection_id=source_id, remote_key__external_id__in=users)
        placements = FortiGateKeyPlacement.objects.filter(conditions)
    records = load_records(query, ids, lock=True) if lock else candidates
    records = list({(record.run.source, record.external_id): record for record in records}.values())
    return records, placements, DeploymentPolicy.objects.none(), deletion.delete_remote


def group_selection(values, lock):
    ids = defaultdict(set)
    for value in values:
        kind, _, pk = value.partition(":")
        if kind not in {"local", "remote"}:
            raise forms.ValidationError("Select valid user groups.")
        ids[kind].add(INTEGER_ID.clean(pk))
    local = load_records(LocalGroup.objects.all(), ids["local"], lock=lock)
    remote = load_records(RemoteUserGroup.objects.select_related("connection"), ids["remote"], lock=lock)
    policies = DeploymentPolicy.objects.filter(Q(local_group__in=local) | Q(remote_group__in=remote))
    placements = FortiGateKeyPlacement.objects.filter(policy__in=policies)
    return local + remote, placements, policies, lambda group: group.delete()


def source_selection(values, lock):
    try:
        ids = {UUID(value) for value in values}
    except ValueError as error:
        raise forms.ValidationError("Select valid remote user sources.") from error
    records = load_records(DirectoryConnection.objects.defer("encrypted_key"), ids, lock=lock)
    policies = DeploymentPolicy.objects.filter(remote_group__connection__in=records)
    placements = FortiGateKeyPlacement.objects.filter(Q(remote_key__connection__in=records) | Q(policy__in=policies))
    return records, placements, policies, deletion.delete_source


SELECTIONS = {
    "local-users": (local_selection, "local_users", "local users",
                    "The selected users, their memberships, and their stored keys will be removed from TACO."),
    "remote-users": (remote_selection, "remote_users", "remote users",
                     "The selected users’ keys and TACO memberships will be removed. Future directory syncs will keep these users excluded."),
    "groups": (group_selection, "user_groups", "user groups",
               "The selected groups and their memberships will be removed. Member accounts and their stored keys stay available."),
    "sources": (source_selection, "directory", "remote user sources",
                "The selected sources, their sync history, mapped groups, imported users, and stored keys will be removed from TACO."),
}


def selection_names(kind, records):
    if kind == "local-users":
        return [f"{record.display_name} · {record.username}" for record in records]
    if kind == "remote-users":
        ids = {source_id for record in records if (source_id := deletion.source_connection_id(record.run.source))}
        sources = {pk.hex: name for pk, name in DirectoryConnection.objects.filter(pk__in=ids).values_list("pk", "name")}
        return [f"{record.email} · {sources.get(record.run.source, 'Deployment source')}" for record in records]
    if kind == "groups":
        return [
            f"{record.name} · {record.connection.name}" if isinstance(record, RemoteUserGroup) else f"{record.name} · Local"
            for record in records
        ]
    return [f"{record.name} · {record.get_provider_display()}" for record in records]


@login_required
@never_cache
@require_POST
def bulk_delete(request, kind):
    require_administrator(request)
    if kind not in SELECTIONS:
        raise Http404
    selection, destination, label, description = SELECTIONS[kind]
    token = request.POST.get("approval")
    issues = []
    try:
        if token:
            approved_kind, operator, values, expected = signing.loads(token, salt=APPROVAL_SALT, max_age=1800)
            if (approved_kind, operator) != (kind, request.user.pk):
                raise signing.BadSignature
        else:
            csv = request.POST.get("selected_ids")
            values = sorted(set(csv.split(",") if csv else request.POST.getlist("records") or request.POST.getlist("users")))
        if not values:
            raise forms.ValidationError("Select at least one record to delete.")
        with transaction.atomic():
            if token:
                list(FortiGate.objects.order_by("pk").select_for_update().values_list("pk", flat=True))
            records, placements, policies, delete = selection(values, bool(token))
            names = selection_names(kind, records)
            placement_count, policy_count = placements.count(), policies.count()
            fingerprint = deletion.approval_digest(kind, (values, names), request.user, placements, policies)
            if token and expected != fingerprint:
                issues.append("The selection or deployment changed. Review the updated plan before confirming again.")
            elif token:
                retirement.enqueue(placements, request.user)
                policies.delete()
                for record in records:
                    delete(record)
                record_activity(request.user, "Bulk deletion completed", f"{len(records)} {label}", administrator_only=True)
                message = f"Deleted {len(records)} {label}."
                if placement_count:
                    message += f" Queued retirement for {placement_count} FortiGate key placements."
                messages.success(request, message)
                return redirect(destination)
    except signing.BadSignature:
        messages.error(request, "The deletion preview expired or belongs to another operator. Select the records again.")
        return redirect(destination)
    except forms.ValidationError as error:
        messages.error(request, error.messages[0])
        return redirect(destination)
    except IntegrityError:
        messages.error(request, "A related record changed during deletion. Select the records again.")
        return redirect(destination)

    return render(request, "directory/confirm_delete.html", {
        "label": f"selected {label}", "name": f"{len(records)} selected", "selected_names": names,
        "description": description, "issues": issues, "placement_count": placement_count, "policy_count": policy_count,
        "approval": signing.dumps([kind, request.user.pk, values, fingerprint], salt=APPROVAL_SALT, compress=True),
        "cancel_url": reverse(destination),
        "retirement_scopes": placements.order_by("target__name", "vdom", "profile").values_list(
            "target__name", "vdom", "profile",
        ).distinct()[:12],
    }, status=409 if issues else 200)
