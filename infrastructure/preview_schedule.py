import logging
from collections import Counter
from datetime import timedelta

from django.db import OperationalError, transaction
from django.db.models import F, Q
from django.db.models.functions import Coalesce, Least
from django.utils import timezone

from . import removal_alerts, removal_guard
from .eligibility import evaluate_policies
from .fortigate import DiscoveryError
from .models import FortiGate, FortiGatePreviewRun, FortiGatePreviewSchedule
from .ownership import scope
from .preview_events import automatic_schedules
from .profile import policies_for, read_inventory
from .provisioning import ProvisioningCheckError
from .sync_plan import build_sync_preview


logger = logging.getLogger(__name__)
RUN_TIMEOUT = timedelta(minutes=10)
HISTORY_LIMIT = 20


@transaction.atomic
def claim_due(now):
    # Expired runs cannot publish if a worker resumes after losing its claim.
    FortiGatePreviewRun.objects.filter(
        status=FortiGatePreviewRun.Status.RUNNING, started_at__lte=now - RUN_TIMEOUT,
    ).update(status=FortiGatePreviewRun.Status.FAILED, finished_at=now, error="The worker did not finish this preview.")
    schedule = FortiGatePreviewSchedule.objects.select_for_update(of=("self",)).filter(
        Q(change_pending_at__lte=now) | Q(interval_minutes__isnull=False, next_run_at__lte=now),
        origin=F("target__origin"), vdom=F("target__vdom"), profile=F("target__profile"),
    ).exclude(runs__status=FortiGatePreviewRun.Status.RUNNING).order_by(
        Least(
            Coalesce("change_pending_at", "next_run_at"), Coalesce("next_run_at", "change_pending_at"),
        ).asc(nulls_last=True), "pk",
    ).first()
    if schedule is None:
        return None
    trigger = FortiGatePreviewRun.Trigger
    change_due = schedule.change_pending_at is not None and schedule.change_pending_at <= now
    drift_due = schedule.interval_minutes and schedule.next_run_at is not None and schedule.next_run_at <= now
    if change_due:
        schedule.change_pending_at = None
    if drift_due:
        schedule.next_run_at = now + timedelta(minutes=schedule.interval_minutes)
    schedule.save(update_fields=["change_pending_at", "next_run_at"])
    reason = trigger.BOTH if change_due and drift_due else trigger.CHANGE if change_due else trigger.DRIFT
    return FortiGatePreviewRun.objects.create(schedule=schedule, started_at=now, trigger=reason)


def collect_result(target):
    inventory = read_inventory(target, include_key_names=True)
    policies = list(policies_for(target))
    eligibility = evaluate_policies(policies)
    changes, _, removals = build_sync_preview(target, policies, None, eligibility, inventory, None)
    proposed = [
        ("Confirm ownership" if change.action == "No change" and change.management_action == "adopt" else change.action, change)
        for change in changes
    ]
    counts = Counter(action for action, _ in proposed)
    return {
        "counts": dict(counts),
        "held_removals": len(removals.entries) if removals.held else 0,
        "removal_fingerprint": removal_alerts.fingerprint(removals),
        "held_placements": [entry["placement"] for entry in removals.entries] if removals.held else [],
        "changes": [
            {
                "user": change.person.name, "source": change.person.source, "action": action,
                "policy": change.policy.name if change.policy else "", "group": change.group,
                "entry": change.entry, "reason": change.reason, "client_limit": change.client_limit,
                "psk_schedule": change.psk_schedule,
            }
            for action, change in proposed if action != "No change"
        ],
    }


@transaction.atomic
def finish(run, *, result=None, error=""):
    # Use the same lock order as live preview observations and target edits.
    target_id = FortiGatePreviewSchedule.objects.values_list("target_id", flat=True).get(pk=run.schedule_id)
    FortiGate.objects.select_for_update().only("pk").get(pk=target_id)
    schedule = FortiGatePreviewSchedule.objects.select_related("target").get(pk=run.schedule_id)
    current = (
        schedule.origin == schedule.target.origin and schedule.vdom == schedule.target.vdom
        and schedule.profile == schedule.target.profile
    )
    if not current:
        error = "The selected FortiGate profile changed during this preview."
    result = dict(result or {})
    digest = result.pop("removal_fingerprint", None)
    held_placements = result.pop("held_placements", None)
    updated = FortiGatePreviewRun.objects.filter(pk=run.pk, status=FortiGatePreviewRun.Status.RUNNING).update(
        status=FortiGatePreviewRun.Status.FAILED if error else FortiGatePreviewRun.Status.SUCCEEDED,
        error=error, result={} if error else result, finished_at=timezone.now(),
    )
    if updated:
        if not error and held_placements:
            removal_guard.remember_hold(schedule.target, held_placements)
        if not error and digest is not None:
            removal_alerts.observe(schedule.target, digest, result["held_removals"], run.started_at, preview=run)
        if not error:
            automatic_schedules(FortiGatePreviewSchedule.objects.filter(
                pk=schedule.pk, auto_claim__isnull=True, auto_issue="",
            )).update(auto_pending_at=timezone.now())
        # Keep the last successful preview even when newer runs all fail.
        last_success = schedule.runs.filter(status=FortiGatePreviewRun.Status.SUCCEEDED).values_list("pk", flat=True).first()
        recent = list(schedule.runs.values_list("pk", flat=True)[:HISTORY_LIMIT])
        schedule.runs.exclude(status=FortiGatePreviewRun.Status.RUNNING).exclude(pk__in=[*recent, last_success]).delete()


def process_one():
    run = claim_due(timezone.now())
    if run is None:
        return False
    schedule = run.schedule
    target = schedule.target
    try:
        if not FortiGatePreviewSchedule.objects.filter(pk=schedule.pk, **scope(target)).exists():
            raise ProvisioningCheckError("The selected FortiGate profile changed before this preview.")
        result = collect_result(target)
    except (DiscoveryError, ProvisioningCheckError) as error:
        finish(run, error=str(error))
    except OperationalError:
        raise
    except Exception as error:
        logger.error("FortiGate preview %s failed (%s)", run.pk, type(error).__name__)
        finish(run, error="TACO could not calculate the scheduled preview.")
    else:
        finish(run, result=result)
    return True
