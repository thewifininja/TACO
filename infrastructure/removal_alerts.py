import hashlib
import json
from datetime import timedelta

from django.db import transaction
from django.db.models import F
from django.urls import reverse
from django.utils import timezone

from accounts import smtp
from accounts.activity import record_activity
from accounts.models import SmtpSettings

from .models import FortiGate, FortiGateRemovalAlert
from .ownership import scope


RETRY_DELAYS = (timedelta(minutes=1), timedelta(minutes=5), timedelta(minutes=20))


def fingerprint(review):
    if not review.held:
        return ""
    data = [review.managed, review.limit, review.percent, sorted(str(entry["placement"]) for entry in review.entries)]
    return hashlib.sha256(json.dumps(data).encode()).hexdigest()


@transaction.atomic
def observe(target, digest, removal_count, observed_at, *, preview=None):
    if not SmtpSettings.objects.filter(pk=1, enabled=True).exists():
        return
    current = FortiGate.objects.select_for_update().filter(
        pk=target.pk, origin=target.origin, vdom=target.vdom, profile=target.profile,
    ).exists()
    if not current:
        return
    observation = FortiGateRemovalAlert.objects.select_for_update().filter(**scope(target)).first()
    if observation is not None and observed_at <= observation.observed_at:
        return
    if observation is None:
        observation = FortiGateRemovalAlert(**scope(target))
    if observation.fingerprint != digest:
        observation.attempts = 0
        observation.next_attempt_at = timezone.now() if digest else None
        observation.preview = preview
    elif preview is not None:
        observation.preview = preview
    observation.observed_at = observed_at
    observation.fingerprint = digest
    observation.removal_count = removal_count
    observation.save()


@transaction.atomic
def process_one():
    config = SmtpSettings.objects.filter(pk=1, enabled=True).first()
    if config is None:
        return False
    now = timezone.now()
    alert = FortiGateRemovalAlert.objects.select_for_update(skip_locked=True, of=("self",)).filter(
        next_attempt_at__lte=now,
        origin=F("target__origin"), vdom=F("target__vdom"), profile=F("target__profile"),
    ).select_related("target").defer("target__encrypted_token", "target__ca_pem", "target__inventory").order_by(
        "next_attempt_at", "pk",
    ).first()
    if alert is None:
        return False
    live_url = config.base_url + reverse("fortigate_sync_preview", args=[alert.target_id])
    links = f"Open a live preview to review and manually approve the changes:\n{live_url}"
    if alert.preview_id is not None:
        saved_url = config.base_url + reverse("fortigate_preview_run", args=[alert.target_id, alert.preview_id])
        links = f"Open the saved preview:\n{saved_url}\n\n{links}"
    body = (
        f"FortiGate: {alert.target.name}\nProfile: {alert.profile}\n"
        f"Proposed removals held for approval: {alert.removal_count}\n\n{links}"
    )
    try:
        smtp.send(config, "TACO removal approval required", body, config.recipients)
    except smtp.SmtpDeliveryError:
        if alert.attempts < len(RETRY_DELAYS):
            alert.next_attempt_at = now + RETRY_DELAYS[alert.attempts]
        else:
            alert.next_attempt_at = None
            record_activity(
                None, "Removal approval email failed", alert.target.name, detail=alert.profile,
                administrator_only=True, status="failed",
            )
    else:
        alert.next_attempt_at = None
        record_activity(None, "Removal approval email sent", alert.target.name, detail=alert.profile, administrator_only=True)
    alert.attempts += 1
    alert.save(update_fields=["attempts", "next_attempt_at"])
    return True
