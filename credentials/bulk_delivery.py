import json
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from itertools import batched

from django.db.models import Exists, OuterRef, Prefetch, Q

from directory.membership import application_is_current
from directory.models import DirectoryConnection, Identity, LocalIdentity, RemoteGroupApply, RemoteGroupMember, RemoteUserGroup
from directory.sync import latest_success

from . import delivery, remote_psk, replacement_email
from .models import LocalPsk, PskDelivery, PskReplacementEmail, RemotePsk


@dataclass(frozen=True)
class Recipient:
    name: str
    source: str
    email: str
    status: str
    placement: int | None = None
    revision: int | None = None
    key_revision: str = ""
    required: tuple = ()

    def job(self, operator):
        return PskDelivery(
            placement_id=self.placement, revision=self.revision, recipient=self.email, requested_by=operator,
            bulk_key_revision=self.key_revision, required_placements=list(self.required),
        )


def digest(rows):
    checksum = sha256()
    for row in rows:
        # Only rows that would send mail need to match the previous approval.
        if row.placement:
            checksum.update(json.dumps([
                row.key_revision, row.email, row.placement, row.required,
            ], separators=(",", ":")).encode())
    return checksum.hexdigest()


def review(kind, ids, *, lock=False):
    connection_groups = defaultdict(list)
    if kind == "groups":
        for connection_id, group_id in RemoteUserGroup.objects.filter(
            pk__in=[pk for scope, pk in ids if scope == "remote"],
        ).values_list("connection_id", "pk"):
            connection_groups[connection_id].append(group_id)

    sources = DirectoryConnection.objects.defer("encrypted_key").order_by("pk")
    if kind == "groups":
        sources = sources.filter(pk__in=connection_groups)
    elif kind == "remote":
        selected_sources = set(Identity.objects.filter(pk__in=ids).values_list("run__source", flat=True))
        sources = sources.filter(pk__in=[source.pk for source in sources if source.source in selected_sources])
    else:
        sources = sources.none()
    sources = list(sources.select_for_update() if lock else sources)

    local = LocalIdentity.objects.order_by("pk")
    if kind == "local":
        local = local.filter(pk__in=ids)
    elif kind == "groups":
        local = local.filter(groups__in=[pk for scope, pk in ids if scope == "local"]).distinct()
    else:
        local = local.none()

    if lock:
        # Reuse the same locks as key edits and snapshot or mapping application.
        local = LocalIdentity.objects.filter(pk__in=local.order_by().values("pk")).order_by("pk").select_for_update()
    rows = []
    for users in batched(local.iterator(chunk_size=1000), 1000):
        keys = LocalPsk.objects.filter(identity_id__in=[user.pk for user in users]).defer("ciphertext")
        rows.extend(evaluate(
            "local", "Local", users, {key.identity_id: key for key in keys},
        ))

    for connection in sources:
        snapshot = latest_success(connection.source)
        if snapshot is None:
            continue
        latest = remote_psk.latest_run(connection)
        active = connection.enabled and latest.pk == snapshot.pk
        users = snapshot.identities.managed().order_by("pk")
        if kind == "groups":
            users = users.filter(Exists(RemoteGroupMember.objects.filter(
                group_id__in=connection_groups[connection.pk], identity__external_id=OuterRef("external_id"),
            )))
        else:
            users = users.filter(pk__in=ids)
        for batch in batched(users.iterator(chunk_size=1000), 1000):
            keys = RemotePsk.objects.filter(
                connection=connection, external_id__in=[user.external_id for user in batch],
            ).defer("ciphertext")
            rows.extend(evaluate(
                "remote", connection.name, batch, {key.external_id: key for key in keys},
                snapshot=snapshot, connection_id=connection.pk, source_active=active,
            ))
    return rows


def evaluate(kind, source, users, keys, *, snapshot=None, connection_id=None, source_active=True):
    local = kind == "local"
    key_field = f"{kind}_key_id"
    key_ids = [key.pk for key in keys.values()]
    placements = defaultdict(list)
    for placement in replacement_email.active_placements().filter(
        **{f"{key_field}__in": key_ids},
    ).select_related("policy").order_by("pk"):
        placements[getattr(placement, key_field)].append(placement)

    if local:
        members = set(LocalIdentity.groups.through.objects.filter(
            localidentity_id__in=[user.pk for user in users],
        ).values_list("localidentity_id", "localgroup_id"))
    else:
        groups = RemoteUserGroup.objects.filter(
            connection_id=connection_id,
            pk__in={placement.policy.remote_group_id for items in placements.values() for placement in items
                    if placement.policy.remote_group_id},
        ).select_related("rule").prefetch_related(Prefetch(
            "applications", queryset=RemoteGroupApply.objects.select_related("snapshot").order_by("-pk")[:1],
            to_attr="latest_applications",
        ))
        current_groups = {
            group.pk for group in groups if group.latest_applications
            and application_is_current(group.latest_applications[0], getattr(group, "rule", None), snapshot)
        }
        members = set(RemoteGroupMember.objects.filter(
            group_id__in=current_groups, identity__external_id__in=keys,
        ).values_list("identity__external_id", "group_id"))

    bulk_ids = [f"{kind}:{key.pk}:{key.revision}" for key in keys.values()]
    delivery_statuses = defaultdict(set)
    for key, first_key, revision, bulk_id, status in PskDelivery.objects.filter(
        Q(**{f"placement__{key_field}__in": key_ids})
        | Q(**{f"first_{key_field}__in": key_ids}) | Q(bulk_key_revision__in=bulk_ids),
        status__in=(*delivery.ACTIVE_OR_SENT, PskDelivery.Status.FAILED),
    ).values_list(f"placement__{key_field}", f"first_{key_field}", "revision", "bulk_key_revision", "status"):
        delivery_statuses[bulk_id or f"{kind}:{key or first_key}:{revision}"].add(status)
    pending = {
        (f"{kind}:{key}:{revision}", recipient)
        for key, revision, recipient in PskReplacementEmail.objects.filter(
            **{f"{key_field}__in": key_ids}, canceled_at__isnull=True, delivery__isnull=True,
        ).values_list(key_field, "revision", "recipient")
    }

    rows = []
    for user in users:
        identifier = user.pk if local else user.external_id
        key = keys.get(identifier)
        status = "Ready to send"
        selected = None
        required = ()
        key_revision = f"{kind}:{key.pk}:{key.revision}" if key else ""
        previous = delivery_statuses.get(key_revision, ())
        if not source_active:
            status = "Source disabled or awaiting a successful sync"
        elif not (user.enabled if local else not user.suspended):
            status = "User disabled"
        elif not delivery.valid_recipient(user.email):
            status = "No valid email address"
        elif key is None:
            status = "No Wi-Fi key"
        elif PskDelivery.Status.SENT in previous:
            status = "Already delivered"
        elif PskDelivery.Status.QUEUED in previous or PskDelivery.Status.SENDING in previous or (key_revision, user.email) in pending:
            status = "Email already queued or requested"
        elif PskDelivery.Status.FAILED in previous:
            status = "Previous delivery failed"
        else:
            tracked = placements[key.pk]
            if key.revision > 1 and tracked and any(item.deployed_revision != key.revision for item in tracked):
                status = "Waiting for replacement deployment"
            else:
                for item in tracked:
                    group_id = item.policy.local_group_id if local else item.policy.remote_group_id
                    if item.deployed_revision == key.revision and (identifier, group_id) in members:
                        selected = item.pk
                        break
                if selected is None:
                    status = "No confirmed deployment"
                elif key.revision > 1:
                    required = tuple(item.pk for item in tracked)
        rows.append(Recipient(
            user.display_name, source, user.email, status, selected, key.revision if key else None, key_revision, required,
        ))
    return rows
