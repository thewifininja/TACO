from datetime import timedelta
from string import Template
from urllib.parse import urlsplit

from django.core import signing
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import transaction
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from accounts import smtp
from accounts.activity import record_activity
from accounts.models import SmtpSettings
from directory.membership import application_is_current
from directory.models import SyncRun

from . import psk, remote_psk
from .models import PskDelivery, PskDeliverySettings, RemotePsk


LINK_SALT = "taco.wifi-delivery.v1"
LINK_LIFETIME = timedelta(hours=48)
CLAIM_TIMEOUT = timedelta(minutes=5)
DEMO_NAME = "Example User"
DEMO_LINK = "https://taco.example.test/wifi-key/#example"


def validate_templates(subject, body):
    title, message = Template(subject), Template(body)
    if not title.is_valid() or title.get_identifiers() or "\n" in subject or "\r" in subject:
        raise ValidationError("Use plain text for the subject. Put placeholders in the message body.")
    if not message.is_valid() or set(message.get_identifiers()) - {"name", "link"}:
        raise ValidationError("Use ${name} and ${link} in the message body. Use $$ for a literal dollar sign.")
    if "link" not in message.get_identifiers():
        raise ValidationError("Include ${link} in the message body.")


@sensitive_variables("link")
def render_message(config, name, link):
    return Template(config.subject).substitute(), Template(config.body).substitute(name=name, link=link)


def get_config():
    delivery = PskDeliverySettings.objects.filter(pk=1).first()
    relay = SmtpSettings.objects.filter(pk=1).first()
    if not delivery or not relay or urlsplit(relay.base_url).scheme != "https":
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
        identity = snapshot.identities.filter(external_id=credential.external_id, suspended=False).first()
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


def queue_first_deployments(policy, placements):
    if not policy.deliver_new_remote_keys or not policy.remote_group_id or not placements or not delivery_available():
        return
    source = policy.remote_group.connection
    snapshot = remote_psk.latest_run(source)
    if not snapshot or snapshot.status != SyncRun.Status.SUCCEEDED or not source.enabled:
        return
    keys = policy.remote_group.members.filter(identity__run__source=source.source).values("identity__external_id")
    key_ids = dict(RemotePsk.objects.filter(
        pk__in=[placement.remote_key_id for placement in placements], connection=source,
        external_id__in=keys,
    ).values_list("pk", "external_id"))
    addresses = dict(snapshot.identities.filter(
        external_id__in=key_ids.values(), suspended=False,
    ).values_list("external_id", "email"))
    queued = [
        PskDelivery(
            placement=placement, first_remote_key_id=placement.remote_key_id,
            recipient=addresses[key_ids[placement.remote_key_id]], revision=placement.deployed_revision,
        )
        for placement in placements
        if valid_recipient(addresses.get(key_ids.get(placement.remote_key_id)))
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


@sensitive_variables("token", "body", "link")
def process_one():
    job = claim()
    if job is None:
        return False
    config, relay = get_config()
    placement = job.placement
    if config and config.enabled and placement and placement.remote_key_id:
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
    token = signing.dumps(str(job.pk), salt=LINK_SALT)
    link = relay.base_url.rstrip("/") + reverse("psk_delivery_retrieve") + "#" + token
    subject, body = render_message(config, current[1].display_name, link)
    try:
        smtp.send(relay, subject, body, [job.recipient])
    except smtp.SmtpDeliveryError:
        set_status(job, PskDelivery.Status.FAILED, "Wi-Fi delivery failed")
    else:
        job.sent_at = timezone.now()
        set_status(job, PskDelivery.Status.SENT, "Wi-Fi delivery sent")
    return True


@transaction.atomic
@sensitive_variables("token", "plaintext")
def redeem(token):
    try:
        job_id = signing.loads(token, salt=LINK_SALT, max_age=LINK_LIFETIME)
        job = PskDelivery.objects.select_for_update().filter(
            pk=job_id, status=PskDelivery.Status.SENT, sent_at__gte=timezone.now() - LINK_LIFETIME,
            redeemed_at__isnull=True,
        ).first()
    except (signing.BadSignature, ValidationError):
        return None
    if job is None:
        return None
    config, _ = get_config()
    if not config or not config.enabled:
        return None
    current = placement_recipient(job.placement)
    if current is None or current[0].revision != job.revision or current[1].email != job.recipient:
        return None
    credential = current[0]
    plaintext = remote_psk.decrypt(credential) if job.placement.remote_key_id else psk.decrypt_local(credential)
    job.redeemed_at = timezone.now()
    job.save(update_fields=["redeemed_at"])
    record_activity(None, "Wi-Fi delivery link redeemed", job.placement.target.name, administrator_only=True)
    return plaintext
