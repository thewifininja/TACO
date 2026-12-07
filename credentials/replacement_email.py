from collections import defaultdict

from django.db import transaction
from django.db.models import F
from django.utils import timezone

from infrastructure.models import FortiGateKeyPlacement

from .models import PskDelivery, PskReplacementEmail


def active_placements():
    return FortiGateKeyPlacement.objects.filter(
        origin=F("target__origin"), vdom=F("target__vdom"), profile=F("target__profile"),
        policy__target_id=F("target_id"), policy__origin=F("origin"),
        policy__vdom=F("vdom"), policy__profile=F("profile"),
    )


def register(job, credentials):
    from .delivery import delivery_available, valid_recipient

    if not delivery_available():
        return
    key_field = "local_key_id" if job.kind == "local" else "remote_key_id"
    recipients = {
        target["key"]: target["email"] for target in job.plan["targets"] if valid_recipient(target["email"])
    }
    required = defaultdict(list)
    for key, placement in active_placements().filter(**{f"{key_field}__in": recipients}).order_by("pk").values_list(key_field, "pk"):
        required[key].append(placement)
    PskReplacementEmail.objects.bulk_create([
        PskReplacementEmail(
            regeneration=job, **{key_field: credential.pk}, revision=credential.revision,
            recipient=recipients[credential.pk], required_placements=required[credential.pk],
        )
        for credential in credentials if credential.pk in recipients
    ], batch_size=1000)


def register_single(credential, recipient, operator, *, remote=False):
    from .delivery import delivery_available, valid_recipient
    from .psk import PskError

    if not delivery_available() or not valid_recipient(recipient):
        raise PskError("Email after deployment requires enabled Wi-Fi delivery and a valid recipient address.")
    key_field = "remote_key_id" if remote else "local_key_id"
    key = {key_field: credential.pk}
    required = list(active_placements().filter(**key).order_by("pk").values_list("pk", flat=True))
    PskReplacementEmail.objects.create(
        **key, revision=credential.revision, recipient=recipient, required_placements=required, requested_by=operator,
    )


def all_required_confirmed(intent):
    key = {"remote_key_id": intent.remote_key_id} if intent.remote_key_id else {"local_key_id": intent.local_key_id}
    required = intent.required_placements
    return not required or active_placements().filter(
        **key, pk__in=required, deployed_revision=intent.revision,
    ).count() == len(required)


@transaction.atomic
def confirm(placements):
    from .delivery import delivery_available, placement_recipient

    if not placements or not delivery_available():
        return
    key_field = "remote_key_id" if placements[0].remote_key_id else "local_key_id"
    verified = {
        getattr(placement, key_field): placement for placement in placements if placement.deployed_revision is not None
    }
    intents = PskReplacementEmail.objects.select_for_update().filter(
        **{f"{key_field}__in": verified},
        delivery__isnull=True, canceled_at__isnull=True,
    ).order_by("pk")
    intents = list(intents)
    if not intents:
        return
    stored = active_placements().filter(pk__in=[placement.pk for placement in verified.values()]).in_bulk()
    ready = []
    for intent in intents:
        observed = verified[getattr(intent, key_field)]
        placement = stored.get(observed.pk)
        if placement is None or placement.deployed_revision != observed.deployed_revision:
            continue
        if placement.deployed_revision > intent.revision:
            intent.canceled_at = timezone.now()
            ready.append(intent)
        if placement.deployed_revision != intent.revision or not all_required_confirmed(intent):
            continue
        match = placement_recipient(placement)
        if match is None:
            continue
        if match[1].email != intent.recipient:
            intent.canceled_at = timezone.now()
        else:
            intent.confirmed_placement = placement
        ready.append(intent)
    PskReplacementEmail.objects.bulk_update(ready, ["confirmed_placement", "canceled_at"], batch_size=1000)


@transaction.atomic
def claim():
    intent = PskReplacementEmail.objects.select_for_update(skip_locked=True).filter(
        confirmed_placement__isnull=False, delivery__isnull=True, canceled_at__isnull=True,
    ).order_by("pk").first()
    if intent is None:
        return None
    job = PskDelivery.objects.create(
        placement_id=intent.confirmed_placement_id, revision=intent.revision,
        recipient=intent.recipient, requested_by_id=(
            intent.regeneration.created_by_id if intent.regeneration_id else intent.requested_by_id
        ),
        status=PskDelivery.Status.SENDING, claimed_at=timezone.now(),
    )
    intent.delivery = job
    intent.save(update_fields=["delivery"])
    return job
