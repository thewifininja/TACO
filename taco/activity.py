
from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Case, CharField, F, OuterRef, Q, Subquery, Value, When
from django.db.models.functions import Cast, Coalesce, Concat, Replace
from django.shortcuts import render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe

from accounts.models import OperatorActivity
from credentials.models import PskEvent, RemotePsk, RemotePskChange, RemotePskReveal
from directory.models import DirectoryConnection, Identity, RemoteGroupApply, SyncRun
from infrastructure.models import (
    FortiGateKeyPlacement, FortiGateKeyRemoval, FortiGateKeyReplacement, FortiGatePreviewRun,
    FortiGateProfileCreation,
)

from .list_forms import OperatorListFilter
from .views import require_operator


KINDS = {"directory": "Directory sync", "preview": "FortiGate preview", "automatic": "Automation", "manual": "Manual activity"}
STATUSES = {"succeeded": "Succeeded", "failed": "Failed", "running": "Running", "queued": "Queued"}
PSK_ACTIONS = {
    PskEvent.Action.GENERATED: "Wi-Fi key generated",
    PskEvent.Action.MANUAL: "Wi-Fi key entered manually",
    PskEvent.Action.REVEALED: "Wi-Fi key revealed",
    PskEvent.Action.RESET: "Wi-Fi key reset",
    PskEvent.Action.CONSTRAINT: "Wi-Fi key client limit changed",
}


def labels(field, choices, default=""):
    return Case(
        *(When(**{field: value}, then=Value(label)) for value, label in choices.items()),
        default=Value(default), output_field=CharField(),
    )


def projection(rows, stream, kind, *, when, subject, action, actor, status=None, detail=None, reference=None):
    return rows.order_by().annotate(
        activity_when=when, activity_subject=subject, activity_action=action, activity_actor=actor,
        activity_status=status if status is not None else Value("succeeded"),
        activity_detail=detail if detail is not None else Value(""),
        activity_reference=reference if reference is not None else Value(""),
        activity_kind=Value(kind), activity_stream=Value(stream), activity_id=F("pk"),
    )


def fortigate_subject():
    return Concat("target__name", Value(" · "), "profile")


def remote_key_identity(connection, external_id):
    identities = Identity.objects.filter(
        run__source=Replace(Cast(OuterRef(connection), CharField()), Value("-"), Value("")),
        run__status=SyncRun.Status.SUCCEEDED, external_id=OuterRef(external_id),
    ).order_by("-run_id", "-pk")
    return Coalesce(Subquery(identities.values("display_name")[:1]), Value(""))


def streams(user, sources):
    source_names = {source.source: source.name for source in sources}
    source_names[settings.DIRECTORY_SOURCE] = "Google Workspace (deployment)" if settings.WORKSPACE_CUSTOMER else "Sample directory"
    yield "directory", projection(
        SyncRun.objects.all(), "directory", "directory",
        when=Coalesce("finished_at", "requested_at"), subject=labels("source", source_names, "Directory source"),
        action=Value("Directory sync"),
        actor=Case(When(scheduled=True, then=Value("Scheduler")), default=F("requested_by__username")),
        status=F("status"), detail=F("error"), reference=F("source"),
    )
    manual = OperatorActivity.objects.all() if user.is_superuser else OperatorActivity.objects.filter(administrator_only=False)
    yield "manual", projection(
        manual.exclude(action__startswith="Automatic "), "operator", "manual", when=F("occurred_at"), subject=F("subject"),
        actor=F("operator__username"), action=F("action"), detail=F("detail"), status=F("status"),
    )
    yield "manual", projection(
        RemoteGroupApply.objects.all(), "membership", "manual", when=F("created_at"), subject=F("group__name"),
        actor=F("operator__username"), action=Value("Group membership applied"),
        detail=Concat(Cast("added", CharField()), Value(" added · "), Cast("removed", CharField()), Value(" removed")),
        reference=Cast("group_id", CharField()),
    )
    if not user.is_superuser:
        return

    yield "automatic", projection(
        manual.filter(action__startswith="Automatic "), "operator", "automatic",
        when=F("occurred_at"), subject=F("subject"), actor=Value("Worker"),
        action=F("action"), detail=F("detail"), status=F("status"),
    )
    yield "preview", projection(
        FortiGatePreviewRun.objects.all(), "preview", "preview",
        when=Coalesce("finished_at", "started_at"), subject=Concat("schedule__target__name", Value(" · "), "schedule__profile"),
        action=Value("FortiGate preview"), actor=Value("Worker"), status=F("status"),
        detail=Concat(
            labels("trigger", dict(FortiGatePreviewRun.Trigger.choices)),
            Case(When(status="failed", then=Concat(Value(" · "), "error", output_field=CharField())), default=Value("")),
        ),
    )
    for model, stream, action, when, actor, detail in (
        (FortiGateProfileCreation, "profile", "FortiGate profile created", "created_at", "operator__username", None),
        (FortiGateKeyPlacement, "placement", "FortiGate key placement recorded", "recorded_at", "recorded_by__username", F("entry")),
        (FortiGateKeyRemoval, "removal", "FortiGate key removed", "occurred_at", "operator__username", F("entry")),
        (FortiGateKeyReplacement, "replacement", "FortiGate key redeployed", "occurred_at", "operator__username", F("entry")),
    ):
        yield "manual", projection(
            model.objects.all(), stream, "manual", when=F(when), subject=fortigate_subject(), actor=F(actor),
            action=Value(action), detail=detail,
        )
    yield "manual", projection(
        PskEvent.objects.all(), "local-key", "manual", when=F("occurred_at"),
        subject=F("credential__identity__display_name"), actor=F("operator__username"), action=labels("action", PSK_ACTIONS),
    )
    for model, stream, when, actor, prefix, action in (
        (RemotePsk, "remote-issue", "created_at", "issued_by__username", "", Value("Remote Wi-Fi key issued")),
        (RemotePskChange, "remote-key", "occurred_at", "operator__username", "credential__", labels("action", PSK_ACTIONS)),
        (RemotePskReveal, "remote-reveal", "occurred_at", "operator__username", "credential__", Value("Remote Wi-Fi key revealed")),
    ):
        yield "manual", projection(
            model.objects.all(), stream, "manual", when=F(when), actor=F(actor),
            subject=F(prefix + "connection__name"), action=action,
            detail=remote_key_identity(prefix + "connection_id", prefix + "external_id"),
        )


FIELDS = (
    "activity_when", "activity_subject", "activity_action", "activity_actor", "activity_status",
    "activity_detail", "activity_reference", "activity_kind", "activity_stream", "activity_id",
)


def activity_links(page, sources):
    source_ids = {source.source for source in sources}
    preview_ids = [row["activity_id"] for row in page if row["activity_stream"] == "preview"]
    previews = {
        run.pk: run for run in FortiGatePreviewRun.objects.filter(pk__in=preview_ids).select_related(
            "schedule__target",
        ).only(
            "status", "schedule__origin", "schedule__vdom", "schedule__profile",
            "schedule__target__origin", "schedule__target__vdom", "schedule__target__profile",
        )
    }
    for row in page:
        stream, ref = row["activity_stream"], row["activity_reference"]
        if stream == "directory":
            if ref in source_ids:
                row["url"] = f"{reverse('directory')}?source={ref}#source-details"
            elif ref == settings.DIRECTORY_SOURCE:
                row["url"] = f"{reverse('directory')}?source=builtin#source-details"
        elif stream == "membership":
            row["url"] = reverse("remote_group_edit", args=[ref]) + "#membership"
        elif stream == "preview" and (run := previews.get(row["activity_id"])):
            schedule = run.schedule
            target = schedule.target
            if (schedule.origin, schedule.vdom, schedule.profile) == (target.origin, target.vdom, target.profile):
                if run.status == FortiGatePreviewRun.Status.SUCCEEDED:
                    row["url"] = reverse("fortigate_preview_run", args=[target.pk, run.pk])
                else:
                    row["url"] = reverse("fortigate_preview_schedule", args=[target.pk])
        row["type_label"] = KINDS[row["activity_kind"]]
        row["status_label"] = STATUSES.get(row["activity_status"], row["activity_status"])


@login_required
@never_cache
@require_safe
def activity(request):
    require_operator(request)
    kinds = KINDS if request.user.is_superuser else {key: KINDS[key] for key in ("directory", "manual")}
    filters = OperatorListFilter(request.GET, placeholder="Search activity, targets, or operators", columns=[
        ("kind", "Filter by event type", [("", "All event types"), *kinds.items()]),
        ("status", "Filter by status", [("", "All statuses"), *STATUSES.items()]),
    ])
    context = filters.table_context()
    kind = filters.cleaned_data.get("kind")
    status = filters.cleaned_data.get("status")
    query = filters.cleaned_data.get("search")
    sources = list(DirectoryConnection.objects.only("name"))
    selections = []
    for stream_kind, rows in streams(request.user, sources):
        if kind and stream_kind != kind:
            continue
        if status:
            rows = rows.filter(activity_status=status)
        if query:
            rows = rows.filter(
                Q(activity_subject__icontains=query) | Q(activity_action__icontains=query)
                | Q(activity_actor__icontains=query) | Q(activity_detail__icontains=query),
            )
        selections.append(rows.values(*FIELDS))
    ordered = selections[0].union(*selections[1:], all=True).order_by("-activity_when", "activity_stream", "-activity_id")
    page = Paginator(ordered, 50).get_page(request.GET.get("page"))
    activity_links(page, sources)
    return render(request, "activity.html", {**context, "page": page})
