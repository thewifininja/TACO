from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction
from django.db.models import Exists, OuterRef
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_safe

from credentials import psk
from credentials.forms import ManualKeySettingsForm, PskGenerationSettingsForm
from credentials.models import LocalPsk, PskEvent
from taco.views import require_operator

from .local_forms import LocalIdentityForm, LocalPreviewForm
from .models import LocalGroup, LocalIdentity
from .policy import evaluate_local


@login_required
@never_cache
@require_safe
def local_users(request):
    require_operator(request)
    return render(request, "directory/local_users.html", {
        "identities": LocalIdentity.objects.prefetch_related("groups").annotate(
            has_psk=Exists(LocalPsk.objects.filter(identity_id=OuterRef("pk")))
        ),
    })


def save_form(form, request, message, *, after_save=None):
    if not form.is_valid():
        return False
    try:
        with transaction.atomic():
            record = form.save()
            if after_save:
                after_save(record)
    except IntegrityError:
        form.add_error(None, "This name is already in use or the directory changed. Review the form and try again.")
        return False
    messages.success(request, message)
    return True


@login_required
@never_cache
@sensitive_post_parameters("manual-key")
@require_http_methods(["GET", "HEAD", "POST"])
def local_user_edit(request, pk=None):
    require_operator(request)
    identity = get_object_or_404(LocalIdentity, pk=pk) if pk is not None else None
    form = LocalIdentityForm(
        request.POST if request.method == "POST" else None, instance=identity,
    )
    mode = "none"
    if request.method == "POST":
        mode = request.POST.get("psk_mode", "generate" if request.POST.get("generate_psk") == "on" else "none")
        if mode not in {"none", "generate", "manual"}:
            form.add_error(None, "Select a valid Wi-Fi PSK option.")
    can_set_psk = identity is None and request.user.is_superuser
    if mode != "none" and not can_set_psk:
        raise PermissionDenied

    generation_form = None
    manual_form = None
    if can_set_psk:
        generation_form = PskGenerationSettingsForm(
            request.POST if mode == "generate" else None, prefix="psk", use_required_attribute=False,
        )
        manual_form = ManualKeySettingsForm(
            request.POST if mode == "manual" else None, prefix="manual", use_required_attribute=False,
        )

    if mode in {"generate", "manual"}:
        valid_user = form.is_valid()
        key_form = generation_form if mode == "generate" else manual_form
        valid_key = key_form.is_valid()
        if valid_user and valid_key:
            def save_key(record):
                if mode == "generate":
                    value, action = generation_form.generate_key(), PskEvent.Action.GENERATED
                else:
                    value, action = manual_form.cleaned_data["key"], PskEvent.Action.MANUAL
                psk.save(record.pk, request.user, value, action, expected_revision=0)

            try:
                if save_form(form, request, "Local user and Wi-Fi PSK saved.", after_save=save_key):
                    return redirect("local_psk", pk=form.instance.pk)
            except psk.PskError as error:
                form.add_error(None, str(error))
    elif save_form(form, request, "Local user saved."):
        return redirect("local_users")
    return render(request, "directory/local_edit.html", {
        "form": form, "title": "Edit local user" if identity else "Add local user",
        "has_groups": LocalGroup.objects.exists(),
        "generation_form": generation_form,
        "manual_form": manual_form,
        "psk_mode": mode,
    })


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def local_preview(request):
    require_operator(request)
    form = LocalPreviewForm(request.POST if request.method == "POST" else None)
    results = evaluate_local(form.cleaned_data["group"]) if form.is_valid() else None
    return render(request, "directory/local_preview.html", {
        "form": form,
        "local_directory": True,
        "results": results,
        "eligible_count": sum(result.eligible for result in (results or ())),
    })
