from datetime import timedelta

from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import transaction
from django.db.models import F, Q
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from accounts import smtp
from accounts.activity import record_activity
from accounts.models import SmtpSettings
from directory.membership import application_is_current
from directory.models import DirectoryConnection, LocalIdentity, SyncRun

from . import psk, remote_psk, replacement_email
from .delivery_templates import render_message
from .models import PskDelivery, PskDeliverySettings, PskReplacementEmail, RemotePsk


CLAIM_TIMEOUT = timedelta(minutes=5)
ACTIVE_OR_SENT = (PskDelivery.Status.QUEUED, PskDelivery.Status.SENDING, PskDelivery.Status.SENT)


def get_config():
    delivery = PskDeliverySettings.objects.filter(pk=1).first()
    relay = SmtpSettings.objects.filter(pk=1).first()
    if not delivery or not relay:
        return None, None
    return delivery, relay


def delivery_available():
    config, _ = get_config()
    return bool(config and config.enabled)


def valid_recipient(address):
    if not address:
        return False
    try:
        validate_email(address)
    except ValidationError:
        return False
    return True


def placement_recipient(placement):
    if placement is None or placement.deployed_revision is None or placement.policy is None:
        return None
    target = placement.target
    policy = placement.policy
    profile = (placement.origin, placement.vdom, placement.profile)
    if (
        profile != (target.origin, target.vdom, target.profile)
        or profile != (policy.origin, policy.vdom, policy.profile)
        or policy.target_id != target.pk
    ):
        return None
    if placement.remote_key_id and policy.remote_group_id:
        credential = placement.remote_key
        group = policy.remote_group
        if group.connection_id != credential.connection_id or not credential.connection.enabled:
            return None
        snapshot = remote_psk.latest_run(credential.connection)
        if not snapshot or snapshot.status != SyncRun.Status.SUCCEEDED:
            return None
        application = group.applications.select_related("snapshot").order_by("-pk").first()
        if not application_is_current(application, getattr(group, "rule", None), snapshot):
            return None
        if not group.members.filter(identity__external_id=credential.external_id).exists():
            return None
        identity = snapshot.identities.managed().filter(external_id=credential.external_id, suspended=False).first()
    elif placement.local_key_id and policy.local_group_id:
        credential = placement.local_key
        identity = credential.identity
        if not identity.enabled or not identity.groups.filter(pk=policy.local_group_id).exists():
            return None
    else:
        return None
    if identity is None or credential.revision != placement.deployed_revision or not valid_recipient(identity.email):
        return None
    return credential, identity


def queue_local_provisioning_email(placement, identity, operator, *, approved_recipient=None):
    recipient = approved_recipient or identity.first_key_email_recipient
    if identity.first_key_email_recipient:
        identity.first_key_email_recipient = ""
        identity.save(update_fields=["first_key_email_recipient"])
    if not recipient or recipient != identity.email or not valid_recipient(recipient) or not delivery_available():
        return False
    if PskReplacementEmail.objects.filter(
        local_key_id=placement.local_key_id, revision=placement.deployed_revision,
        recipient=recipient, canceled_at__isnull=True,
    ).exists():
        return False
    if PskDelivery.objects.filter(
        Q(placement__local_key_id=placement.local_key_id, recipient=recipient)
        | Q(bulk_key_revision=f"local:{placement.local_key_id}:{placement.deployed_revision}"),
        revision=placement.deployed_revision, status__in=ACTIVE_OR_SENT,
    ).exists():
        return False
    _, created = PskDelivery.objects.get_or_create(first_local_key_id=placement.local_key_id, defaults={
        "placement": placement, "revision": placement.deployed_revision, "recipient": recipient, "requested_by": operator,
    })
    if created:
        record_activity(operator, "Wi-Fi delivery queued", placement.target.name, administrator_only=True)
    return created


def queue_first_deployments(policy, placements):
    if not policy.deliver_new_remote_keys or not policy.remote_group_id or not placements or not delivery_available():
        return
    source = policy.remote_group.connection
    snapshot = remote_psk.latest_run(source)
    if not snapshot or snapshot.status != SyncRun.Status.SUCCEEDED or not source.enabled:
        return
    keys = policy.remote_group.members.filter(identity__run__source=source.source).values("identity__external_id")
    replacement_keys = PskReplacementEmail.objects.filter(
        remote_key_id__in=[placement.remote_key_id for placement in placements], revision=F("remote_key__revision"),
    ).values("remote_key_id")
    key_ids = dict(RemotePsk.objects.filter(
        pk__in=[placement.remote_key_id for placement in placements], connection=source,
        external_id__in=keys,
    ).exclude(pk__in=replacement_keys).values_list("pk", "external_id"))
    addresses = dict(snapshot.identities.filter(
        external_id__in=key_ids.values(), suspended=False,
    ).values_list("external_id", "email"))
    previously_queued = set(PskDelivery.objects.filter(
        placement__remote_key_id__in=key_ids, revision=F("placement__remote_key__revision"),
        status__in=ACTIVE_OR_SENT,
    ).values_list("placement__remote_key_id", "recipient"))
    bulk_revisions = set(PskDelivery.objects.filter(
        bulk_key_revision__in=[
            f"remote:{placement.remote_key_id}:{placement.deployed_revision}" for placement in placements
        ],
        status__in=ACTIVE_OR_SENT,
    ).values_list("bulk_key_revision", flat=True))
    queued = [
        PskDelivery(
            placement=placement, first_remote_key_id=placement.remote_key_id,
            recipient=addresses[key_ids[placement.remote_key_id]], revision=placement.deployed_revision,
        )
        for placement in placements
        if valid_recipient(addresses.get(key_ids.get(placement.remote_key_id)))
        and (placement.remote_key_id, addresses[key_ids[placement.remote_key_id]]) not in previously_queued
        and f"remote:{placement.remote_key_id}:{placement.deployed_revision}" not in bulk_revisions
    ]
    PskDelivery.objects.bulk_create(queued, ignore_conflicts=True, batch_size=1000)


@transaction.atomic
def set_status(job, status, action):
    updated = PskDelivery.objects.filter(pk=job.pk, status=PskDelivery.Status.SENDING).update(status=status, sent_at=job.sent_at)
    if updated:
        record_activity(
            job.requested_by, action, "Wi-Fi delivery",
            administrator_only=True, status="failed" if status == PskDelivery.Status.FAILED else "succeeded",
        )


@transaction.atomic
def claim():
    now = timezone.now()
    stale = PskDelivery.objects.filter(status=PskDelivery.Status.SENDING, claimed_at__lt=now - CLAIM_TIMEOUT)
    if stale.update(status=PskDelivery.Status.FAILED):
        record_activity(None, "Wi-Fi delivery interrupted", "Wi-Fi delivery", administrator_only=True, status="failed")
    job = PskDelivery.objects.select_for_update(skip_locked=True).filter(
        status=PskDelivery.Status.QUEUED, available_at__lte=now,
    ).order_by("available_at", "created_at", "pk").first()
    if job is not None:
        job.status = PskDelivery.Status.SENDING
        job.claimed_at = now
        job.save(update_fields=["status", "claimed_at"])
    return job


def process_one():
    job = claim() or replacement_email.claim()
    if job is None:
        return False
    intent = getattr(job, "replacement_email", None)
    if intent is None and not job.bulk_key_revision:
        return deliver(job)
    if job.bulk_key_revision:
        return deliver_bulk(job)
    with transaction.atomic():
        if intent.remote_key_id:
            owner = DirectoryConnection.objects.filter(pk=intent.remote_key.connection_id)
        else:
            owner = LocalIdentity.objects.filter(pk=intent.local_key.identity_id)
        if not owner.select_for_update().exists() or not replacement_email.all_required_confirmed(intent):
            set_status(job, PskDelivery.Status.CANCELED, "Replacement Wi-Fi delivery canceled")
            return True
        job.refresh_from_db()
        if job.status != PskDelivery.Status.SENDING:
            return True
        return deliver(job, replacing=True)


@transaction.atomic
def deliver_bulk(job):
    placement = job.placement
    if placement is None:
        set_status(job, PskDelivery.Status.CANCELED, "Wi-Fi delivery canceled")
        return True
    if placement.remote_key_id:
        owner = DirectoryConnection.objects.filter(pk=placement.remote_key.connection_id)
        key = {"remote_key_id": placement.remote_key_id}
    else:
        owner = LocalIdentity.objects.filter(pk=placement.local_key.identity_id)
        key = {"local_key_id": placement.local_key_id}
    if not owner.select_for_update().exists():
        set_status(job, PskDelivery.Status.CANCELED, "Wi-Fi delivery canceled")
        return True

    job.refresh_from_db()
    if job.status != PskDelivery.Status.SENDING:
        return True
    if job.required_placements:
        tracked = replacement_email.active_placements().filter(**key)
        confirmed = set(tracked.filter(deployed_revision=job.revision).values_list("pk", flat=True))
        if not set(job.required_placements) <= confirmed or tracked.exclude(pk__in=confirmed).exists():
            set_status(job, PskDelivery.Status.CANCELED, "Wi-Fi delivery canceled")
            return True
    return deliver(job)


@sensitive_variables("key", "message")
def deliver(job, *, replacing=False):
    config, relay = get_config()
    placement = job.placement
    if not replacing and config and config.enabled and placement and placement.remote_key_id:
        source = placement.remote_key.connection
        run = remote_psk.latest_run(source)
        now = timezone.now()
        if source.enabled and run and run.status != SyncRun.Status.SUCCEEDED and job.created_at >= now - timedelta(days=1):
            PskDelivery.objects.filter(pk=job.pk, status=PskDelivery.Status.SENDING).update(
                status=PskDelivery.Status.QUEUED, claimed_at=None, available_at=now + timedelta(minutes=1),
            )
            return True
    current = placement_recipient(placement)
    if not config or not config.enabled or current is None or current[0].revision != job.revision or current[1].email != job.recipient:
        set_status(job, PskDelivery.Status.CANCELED, "Wi-Fi delivery canceled")
        return True
    if job.first_remote_key_id and not job.placement.policy.deliver_new_remote_keys:
        set_status(job, PskDelivery.Status.CANCELED, "Wi-Fi delivery canceled")
        return True
    credential, identity = current
    try:
        key = remote_psk.decrypt(credential) if placement.remote_key_id else psk.decrypt_local(credential)
        message = render_message(config, identity.display_name, key)
        smtp.send(relay, message.subject, message.text, [job.recipient], html_body=message.html)
    except (psk.PskError, smtp.SmtpDeliveryError, KeyError, ValueError):
        set_status(job, PskDelivery.Status.FAILED, "Wi-Fi delivery failed")
    else:
        job.sent_at = timezone.now()
        set_status(job, PskDelivery.Status.SENT, "Wi-Fi delivery sent")
    return True
