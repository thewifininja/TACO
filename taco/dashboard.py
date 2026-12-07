from dataclasses import dataclass

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db.models import F, Window
from django.db.models.fields.json import KeyTransform
from django.db.models.functions import RowNumber
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe

from directory.membership import application_is_current
from directory.models import DirectoryConnection, RemoteGroupApply, RemoteUserGroup, SyncRun
from infrastructure.models import FortiGate, FortiGateKeyRetirement, FortiGatePreviewRun, FortiGatePreviewSchedule

from .views import require_operator


@dataclass(frozen=True)
class ReviewItem:
    title: str
    subject: str
    detail: str
    url: str
    link: str
    status: str = "queued"


def latest_by(queryset, field, *ordering):
    rows = queryset.annotate(
        dashboard_rank=Window(expression=RowNumber(), partition_by=[F(field)], order_by=ordering),
    ).filter(dashboard_rank=1)
    return {getattr(row, field): row for row in rows}


def directory_status():
    sources = [
        {
            "name": connection.name,
            "provider": connection.get_provider_display(),
            "id": connection.source,
            "named": True,
            "enabled": connection.enabled,
            "next_sync": connection.next_sync_at if connection.enabled else None,
            "url": f"{reverse('directory')}?source={connection.source}#source-details",
        }
        for connection in DirectoryConnection.objects.only("id", "name", "provider", "enabled", "next_sync_at")
    ]
    if settings.WORKSPACE_CUSTOMER:
        sources.append({
            "name": "Google Workspace (deployment)",
            "provider": "Deployment managed",
            "id": settings.DIRECTORY_SOURCE,
            "enabled": True,
            "url": f"{reverse('directory')}?source=builtin#source-details",
        })
    runs = SyncRun.objects.filter(source__in=[source["id"] for source in sources])
    latest = latest_by(runs, "source", F("pk").desc())
    successful = latest_by(runs.filter(status=SyncRun.Status.SUCCEEDED), "source", F("pk").desc())
    review = []
    for source in sources:
        run = latest.get(source["id"])
        source["latest"] = run
        source["last_success"] = successful.get(source["id"])
        if source["enabled"] and run and run.status == SyncRun.Status.FAILED:
            review.append(ReviewItem("Directory sync failed", source["name"], run.error, source["url"], "Sync details", "failed"))

    ready = {
        source["id"]: source["latest"] for source in sources
        if source.get("named") and source["enabled"] and source["latest"] and source["latest"].status == SyncRun.Status.SUCCEEDED
    }
    groups = list(RemoteUserGroup.objects.filter(
        connection_id__in=ready, rule__isnull=False,
    ).select_related("rule", "connection").defer("connection__encrypted_key"))
    applications = latest_by(RemoteGroupApply.objects.filter(group__in=groups).select_related("snapshot"), "group_id", F("pk").desc())
    for group in groups:
        if not application_is_current(applications.get(group.pk), group.rule, ready[group.connection.source]):
            review.append(ReviewItem(
                "Membership review", group.name, group.connection.name,
                reverse("remote_group_edit", args=[group.pk]) + "#membership", "Review membership",
            ))
    return sources, review


def fortigate_status():
    targets = FortiGate.objects.exclude(profile="").only("name", "profile", "vdom")
    schedules = {
        schedule.target_id: schedule for schedule in FortiGatePreviewSchedule.objects.filter(
            target__in=targets, origin=F("target__origin"), vdom=F("target__vdom"), profile=F("target__profile"),
        )
    }
    runs = FortiGatePreviewRun.objects.filter(schedule__in=schedules.values()).defer("result").annotate(
        counts=KeyTransform("counts", "result"), held_removals=KeyTransform("held_removals", "result"),
        first_change=KeyTransform("0", KeyTransform("changes", "result")),
    )
    latest = latest_by(runs, "schedule_id", F("started_at").desc(), F("pk").desc())
    successful = latest_by(
        runs.filter(status=FortiGatePreviewRun.Status.SUCCEEDED), "schedule_id", F("started_at").desc(), F("pk").desc(),
    )
    profiles, review = [], []
    for target in targets:
        schedule = schedules.get(target.pk)
        run = latest.get(schedule.pk) if schedule else None
        saved = successful.get(schedule.pk) if schedule else None
        history_url = reverse("fortigate_preview_schedule", args=[target.pk])
        saved_url = reverse("fortigate_preview_run", args=[target.pk, saved.pk]) if saved else None
        counts = (saved.counts or {}) if saved else {}
        profiles.append({
            "target": target, "schedule": schedule, "latest": run, "saved": saved,
            "saved_url": saved_url, "history_url": history_url, "counts": counts,
        })

        subject = f"{target.name} · {target.profile}"
        if schedule and (schedule.auto_issue or schedule.auto_interrupted):
            detail = schedule.auto_issue or "The last attempt was interrupted. Check live inventory before resuming."
            review.append(ReviewItem("FortiGate automation paused", subject, detail, history_url, "Open automation settings", "failed"))
        if not run:
            continue
        if run.status == FortiGatePreviewRun.Status.FAILED:
            review.append(ReviewItem("FortiGate preview failed", subject, run.error, history_url, "Run history", "failed"))
        elif run.status == FortiGatePreviewRun.Status.SUCCEEDED:
            detail = []
            title = "FortiGate changes to review"
            covered_actions = {"No change"}
            if run.held_removals:
                count = run.held_removals
                keys = "key" if count == 1 else "keys"
                title = "Removal batch held"
                detail.append(f"{count} {keys} in the saved plan require batch approval")
                covered_actions.add("Remove")
            detail.extend(f"{action} {count}" for action, count in counts.items() if count and action not in covered_actions)
            if detail:
                if not run.held_removals and sum(count for action, count in counts.items() if action != "No change") == 1:
                    change = run.first_change or {}
                    detail.extend(change[field] for field in ("user", "policy") if change.get(field))
                review.append(ReviewItem(
                    title, subject, " · ".join(detail), reverse("fortigate_sync_preview", args=[target.pk]), "Review live preview",
                ))
    return profiles, review


@login_required
@never_cache
@require_safe
def dashboard(request):
    require_operator(request)
    if request.key_access is not None:
        if request.key_access.local:
            return redirect("local_users")
        if request.key_access.remote:
            return redirect("remote_users")
        raise PermissionDenied
    sources, review = directory_status()
    profiles = []
    if request.user.is_superuser:
        profiles, fortigate_review = fortigate_status()
        review.extend(fortigate_review)
        failures = FortiGateKeyRetirement.objects.filter(status=FortiGateKeyRetirement.Status.FAILED).count()
        pending = FortiGateKeyRetirement.objects.filter(status=FortiGateKeyRetirement.Status.QUEUED).count()
        for count, title, detail, status in (
            (failures, "Key retirement failed", "to review", "failed"),
            (pending, "Key retirement queued", "awaiting confirmation", "queued"),
        ):
            if not count:
                continue
            placements = "placement" if count == 1 else "placements"
            review.append(ReviewItem(
                title, "FortiGate", f"{count} tracked key {placements} {detail}.",
                reverse("fortigate_retirements"), "Review retirements", status,
            ))
    review.sort(key=lambda item: (item.status != "failed", item.title != "Removal batch held"))
    return render(request, "dashboard.html", {"sources": sources, "profiles": profiles, "review": review})
