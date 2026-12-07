from collections import defaultdict
from datetime import UTC
from uuid import UUID

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods, require_POST, require_safe

from accounts.operators import require_administrator
from directory import local_bulk
from directory.models import Identity

from . import delivery, regeneration
from .forms import CHARACTER_SETS, SEPARATORS, PskGenerationSettingsForm
from .models import PskDelivery, PskRegeneration, RemotePsk


class ApprovalForm(forms.Form):
    generation_mode = forms.ChoiceField(
        label="Generation settings",
        choices=[("saved", "Use existing settings"), ("custom", "Customize for this run")],
        initial="saved", required=False,
    )
    confirm = forms.BooleanField(label="I approve replacing the keys in this preview")
    email_replacements = forms.BooleanField(
        label="Email replacement keys after FortiGate confirms deployment", required=False,
    )
    run_at = forms.CharField(
        label="Run at", required=False, max_length=32,
        widget=forms.DateTimeInput(attrs={"type": "datetime-local", "step": "60"}),
    )
    run_at_iso = forms.CharField(required=False, max_length=40, widget=forms.HiddenInput)

    def clean(self):
        data = super().clean()
        if self.data.get("action") != "schedule":
            return data
        try:
            when = parse_datetime(data.get("run_at_iso") or data.get("run_at") or "")
        except ValueError:
            when = None
        if when is None:
            self.add_error("run_at", "Enter the date and time for this one-off run.")
        else:
            if timezone.is_naive(when):
                when = when.replace(tzinfo=UTC)
            if when <= timezone.now():
                self.add_error("run_at", "Choose a time in the future.")
            else:
                data["run_at"] = when
        return data


def selected_remote_keys(data):
    field = forms.IntegerField(min_value=1, max_value=2**63 - 1)
    csv = data.get("selected_ids")
    if not csv and "records" not in data:
        return {field.clean(key) for key in data.getlist("keys")}
    ids = {field.clean(value) for value in (csv.split(",") if csv else data.getlist("records"))}
    identities = Identity.objects.managed().filter(pk__in=ids, suspended=False)
    sources = defaultdict(set)
    for source, external_id in identities.values_list("run__source", "external_id"):
        try:
            sources[UUID(hex=source)].add(external_id)
        except ValueError:
            continue
    conditions = Q()
    for source, external_ids in sources.items():
        conditions |= Q(connection_id=source, external_id__in=external_ids)
    keys = set(RemotePsk.objects.filter(conditions).values_list("pk", flat=True)) if sources else set()
    if len(keys) != len(ids):
        raise regeneration.RegenerationError("Select current remote users with existing keys for regeneration.")
    return keys


@login_required
@never_cache
@require_POST
def preview(request, kind):
    require_administrator(request)
    if kind == PskRegeneration.Kind.LOCAL:
        return_to = "local_users"
        try:
            token = request.POST.get("selection")
            if token:
                reviewed = local_bulk.read_selection(token, request.user)
                rules = PskGenerationSettingsForm(request.POST, prefix="bulk-psk")
            else:
                data = request.POST.copy()
                if "selected_ids" in data:
                    data.setlist("users", data["selected_ids"].split(","))
                selection = local_bulk.BulkSelectionForm(data)
                if not selection.is_valid():
                    raise regeneration.RegenerationError("Select at least one valid local user.")
                users = list(selection.cleaned_data["users"])
                revisions = local_bulk.key_revisions(users)
                reviewed = {user.pk: (user.enabled, revisions.get(user.pk, 0)) for user in users}
                rules = PskGenerationSettingsForm.from_saved({})
            if not rules.is_valid():
                messages.error(request, "Review the key generation settings and select the users again.")
                return redirect(return_to)
            job = regeneration.create_local_preview(request.user, reviewed, rules.cleaned_data)
        except (local_bulk.BulkEditError, regeneration.RegenerationError) as error:
            messages.error(request, str(error))
            return redirect(return_to)
    else:
        try:
            keys = selected_remote_keys(request.POST)
            job = regeneration.create_remote_preview(request.user, keys)
        except (forms.ValidationError, regeneration.RegenerationError) as error:
            message = str(error) if isinstance(error, regeneration.RegenerationError) else "Select valid remote users."
            messages.error(request, message)
            return redirect("remote_users")
    return redirect("psk_regeneration_job", pk=job.pk)


@login_required
@never_cache
@require_safe
def jobs(request):
    require_administrator(request)
    queryset = PskRegeneration.objects.filter(
        ~Q(status=PskRegeneration.Status.DRAFT) | Q(created_by=request.user),
    ).defer("plan").order_by("-created_at", "-pk")
    return render(request, "credentials/regeneration_jobs.html", {
        "page": Paginator(queryset, 25).get_page(request.GET.get("page")),
    })


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def job(request, pk):
    require_administrator(request)
    action = request.POST.get("action")
    form = ApprovalForm(request.POST if action in {"run", "schedule"} else None)
    if request.method == "POST":
        with transaction.atomic():
            current = get_object_or_404(PskRegeneration.objects.select_for_update(), pk=pk)
            if current.status == PskRegeneration.Status.DRAFT and current.created_by_id != request.user.pk:
                raise PermissionDenied
            if action == "cancel" and current.status in {PskRegeneration.Status.DRAFT, PskRegeneration.Status.PENDING}:
                current.status = PskRegeneration.Status.CANCELED
                current.finished_at = timezone.now()
                current.save(update_fields=["status", "finished_at"])
                regeneration.audit(current, "Bulk Wi-Fi key regeneration canceled", operator=request.user)
            elif action in {"run", "schedule"} and current.status == PskRegeneration.Status.DRAFT:
                custom = request.POST.get("generation_mode") == "custom"
                generator = override_form(current, request.POST if custom else None)
                valid_approval = form.is_valid()
                valid_format = not custom or generator.is_valid()
                if not custom and current.kind == PskRegeneration.Kind.REMOTE and None in current.plan["rules"].values():
                    form.add_error("generation_mode", "Choose a custom format or review the source’s saved settings.")
                    valid_approval = False
                email_replacements = form.cleaned_data.get("email_replacements")
                if email_replacements and (not delivery.delivery_available() or not email_recipient_count(current)):
                    form.add_error("email_replacements", "Enable Wi-Fi delivery and preview users with valid email addresses.")
                    valid_approval = False
                if valid_approval and valid_format:
                    now = timezone.now()
                    current.status = PskRegeneration.Status.PENDING
                    current.approved_at = now
                    current.run_at = form.cleaned_data["run_at"] if action == "schedule" else now
                    fields = ["status", "approved_at", "run_at"]
                    if custom:
                        current.plan["generation_override"] = generator.cleaned_data
                    if email_replacements:
                        current.plan["email_replacements"] = True
                    if custom or email_replacements:
                        fields.append("plan")
                    current.save(update_fields=fields)
                    event = "Bulk Wi-Fi key regeneration scheduled" if action == "schedule" else "Bulk Wi-Fi key regeneration approved"
                    regeneration.audit(current, event, operator=request.user)
                else:
                    return render_job(request, current, form, generator=generator)
        return redirect("psk_regeneration_job", pk=pk)
    current = get_object_or_404(PskRegeneration, pk=pk)
    if current.status == PskRegeneration.Status.DRAFT and current.created_by_id != request.user.pk:
        raise PermissionDenied
    return render_job(request, current, form)


def saved_format(job):
    if job.kind == PskRegeneration.Kind.LOCAL:
        return job.plan["rules"]
    rules = list(job.plan["rules"].values())
    return rules[0] if len(rules) == 1 else None


def override_form(job, data=None):
    return PskGenerationSettingsForm(data, initial=saved_format(job), prefix="replacement")


def format_summary(settings):
    if settings["generation_style"] == "words":
        return f'{settings["word_count"]} common words · {SEPARATORS[settings["separator"]][0]}'
    minimum, maximum = settings["minimum"], settings["maximum"]
    length = str(minimum) if minimum == maximum else f"{minimum}–{maximum}"
    sets = ", ".join(CHARACTER_SETS[key][0] for key in settings["character_sets"])
    return f"{length} characters · {sets}"


def email_recipient_count(job):
    return sum(delivery.valid_recipient(target.get("email")) for target in job.plan["targets"])


def render_job(request, job, form, *, generator=None):
    targets = job.plan["targets"]
    skipped = job.plan["skipped"]
    custom = job.plan.get("generation_override")
    saved = saved_format(job)
    email_requested = job.plan.get("email_replacements", False)
    email_status = {}
    if email_requested and job.status == PskRegeneration.Status.SUCCEEDED:
        counts = dict(job.replacement_emails.order_by().values("delivery__status").annotate(
            count=Count("pk", filter=Q(canceled_at__isnull=True)),
        ).values_list("delivery__status", "count"))
        email_status = {
            "waiting": counts.get(None, 0), "sent": counts.get(PskDelivery.Status.SENT, 0),
            "sending": counts.get(PskDelivery.Status.SENDING, 0),
            "failed": counts.get(PskDelivery.Status.FAILED, 0) + counts.get(PskDelivery.Status.CANCELED, 0)
            + job.replacement_emails.filter(canceled_at__isnull=False).count(),
        }
    return render(request, "credentials/regeneration_job.html", {
        "job": job, "form": form, "target_count": len(targets), "skipped_count": len(skipped),
        "page": Paginator(targets + skipped, 50).get_page(request.GET.get("page")),
        "generate_form": generator if generator is not None else override_form(job),
        "generation_summary": format_summary(custom or saved) if custom or saved else "Each source’s saved settings",
        "email_enabled": delivery.delivery_available(), "email_count": email_recipient_count(job),
        "email_requested": email_requested, "email_status": email_status,
    })
