import logging
from collections import Counter
from datetime import timedelta

from django.db import OperationalError, transaction
from django.db.models import F
from django.utils import timezone

from .eligibility import evaluate_policies
from .fortigate import DiscoveryError
from .models import FortiGatePreviewRun, FortiGatePreviewSchedule
from .ownership import scope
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
        interval_minutes__isnull=False, next_run_at__lte=now,
        origin=F("target__origin"), vdom=F("target__vdom"), profile=F("target__profile"),
    ).exclude(runs__status=FortiGatePreviewRun.Status.RUNNING).order_by("next_run_at", "pk").first()
    if schedule is None:
        return None
    schedule.next_run_at = now + timedelta(minutes=schedule.interval_minutes)
    schedule.save(update_fields=["next_run_at"])
    return FortiGatePreviewRun.objects.create(schedule=schedule, started_at=now)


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
        "changes": [
            {
                "user": change.person.name, "source": change.person.source, "action": action,
                "policy": change.policy.name if change.policy else "", "group": change.group,
                "entry": change.entry, "reason": change.reason, "client_limit": change.client_limit,
            }
            for action, change in proposed if action != "No change"
        ],
    }


@transaction.atomic
def finish(run, *, result=None, error=""):
    schedule = FortiGatePreviewSchedule.objects.select_related("target").get(pk=run.schedule_id)
    current = (
        schedule.origin == schedule.target.origin and schedule.vdom == schedule.target.vdom
        and schedule.profile == schedule.target.profile
    )
    if not current:
        error = "The selected FortiGate profile changed during this preview."
    updated = FortiGatePreviewRun.objects.filter(pk=run.pk, status=FortiGatePreviewRun.Status.RUNNING).update(
        status=FortiGatePreviewRun.Status.FAILED if error else FortiGatePreviewRun.Status.SUCCEEDED,
        error=error, result={} if error else result, finished_at=timezone.now(),
    )
    if updated:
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
