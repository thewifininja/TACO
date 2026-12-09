from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction
from django.db.models import Exists, OuterRef, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_safe

from accounts.activity import record_activity
from credentials import delivery, psk
from credentials.forms import (
    GeneratePskForm, KeyConstraintsForm, ManualKeySettingsForm, ManualPskForm, PskGenerationSettingsForm,
)
from credentials.models import LocalPsk, PskEvent
from infrastructure.models import FortiGateKeyPlacement
from infrastructure.preview_events import active_policies, queue_profiles
from taco.views import require_operator

from . import deletion, local_bulk
from .local_forms import LocalIdentityForm, LocalPreviewForm, LocalUsersFilter
from .models import LocalGroup, LocalIdentity
from .policy import evaluate_local


@login_required
@never_cache
@require_safe
def local_users(request):
    require_operator(request)
    access = request.key_access
    show_keys = request.user.is_superuser or bool(access and access.local)
    filters = LocalUsersFilter(request.GET, can_view_psk=show_keys)
    context = filters.table_context()
    values = filters.cleaned_data
    identities = LocalIdentity.objects.prefetch_related("groups")
    if show_keys:
        identities = identities.annotate(
            has_psk=Exists(LocalPsk.objects.filter(identity_id=OuterRef("pk"))),
        )
    if search := values.get("search"):
        identities = identities.filter(
            Q(display_name__icontains=search) | Q(username__icontains=search)
            | Q(email__icontains=search) | Q(groups__name__icontains=search),
        ).distinct()
    if email := values.get("email"):
        identities = identities.filter(email="") if email == "missing" else identities.exclude(email="")
    if group := values.get("group"):
        identities = identities.filter(groups__isnull=True) if group == "none" else identities.filter(groups=group)
    if status := values.get("status"):
        identities = identities.filter(enabled=status == "enabled")
    if key_state := values.get("psk"):
        if key_state == "missing":
            identities = identities.filter(has_psk=False)
        else:
            identities = identities.filter(has_psk=True, enabled=key_state == "available")
    return render(request, "directory/local_users.html", {
        **context, "identities": list(identities), "show_keys": show_keys,
        "can_reveal_key": request.user.is_superuser or bool(access and access.reveal_local),
    })


@login_required
@never_cache
@require_http_methods(["POST"])
def local_user_bulk_edit(request):
    require_operator(request)
    action = request.POST.get("action")
    if action == "generate" and not request.user.is_superuser:
        raise PermissionDenied
    if action == "generate" and request.POST.get("replace") == "on":
        messages.error(request, "Use Preview key regeneration to approve replacement of existing keys.")
        return redirect("local_users")
    token = request.POST.get("selection")
    try:
        if action == "review":
            data = request.POST.copy()
            if "selected_ids" in data:
                data.setlist("users", data["selected_ids"].split(","))
            selection_form = local_bulk.BulkSelectionForm(data)
            if not selection_form.is_valid():
                raise local_bulk.BulkEditError("Select at least one valid local user.")
            token = local_bulk.sign_selection(list(selection_form.cleaned_data["users"]), request.user)
        selection = local_bulk.read_selection(token or "", request.user)
        identities = list(LocalIdentity.objects.filter(pk__in=selection))
        if len(identities) != len(selection):
            raise local_bulk.BulkEditError("The selection changed. Select the users again.")
    except local_bulk.BulkEditError as error:
        messages.error(request, str(error))
        return redirect("local_users")

    group_form = local_bulk.BulkGroupsForm(request.POST if action in {"add_groups", "remove_groups"} else None)
    generator = None
    if request.user.is_superuser:
        generator = PskGenerationSettingsForm(
            request.POST if action == "generate" else None, prefix="bulk-psk",
        )

    error = None
    try:
        if action in {"enable", "disable"}:
            message = local_bulk.apply_bulk_edit(selection, action, request.user)
        elif action in {"add_groups", "remove_groups"} and group_form.is_valid():
            message = local_bulk.apply_bulk_edit(selection, action, request.user, groups=group_form.cleaned_data["groups"])
        elif action == "generate" and generator.is_valid():
            message = local_bulk.apply_bulk_edit(selection, action, request.user, generator=generator)
        elif action not in {"review", "add_groups", "remove_groups", "generate"}:
            return render(request, "400.html", status=400)
        else:
            message = None
    except (local_bulk.BulkEditError, psk.PskError) as exc:
        error = str(exc)
        message = None
    if message:
        messages.success(request, message)
        return redirect("local_users")
    return render(request, "directory/local_bulk_edit.html", {
        "identities": identities,
        "selection": token,
        "group_form": group_form,
        "has_groups": LocalGroup.objects.exists(),
        "generate_form": generator,
        "error": error,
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


def psk_editor_url(pk, *, legacy=False):
    if legacy:
        return reverse("local_psk", args=[pk])
    return reverse("local_user_edit", args=[pk]) + "#wifi-psk"


def edit_user_psk(request, identity, action, *, legacy):
    credential = LocalPsk.objects.filter(identity=identity).defer("ciphertext").first()
    generate_form = GeneratePskForm(credential, request.POST if action == "generate" else None, prefix="generate")
    manual_form = ManualPskForm(credential, request.POST if action == "manual" else None, prefix="manual")
    constraints_form = KeyConstraintsForm(
        credential, request.POST if action == "constraints" else None, prefix="constraints",
    ) if credential else None
    plaintext = None
    error = None

    try:
        if action is not None:
            if action == "reveal":
                plaintext = psk.reveal(identity.pk, request.user)
            elif action == "constraints":
                if constraints_form is None:
                    raise psk.PskError("Set a PSK for this user first.")
                if constraints_form.is_valid():
                    data = constraints_form.cleaned_data
                    psk.save_constraints(
                        identity.pk, request.user, mode=None if data["client_limit_mode"] == "inherit" else data["client_limit_mode"],
                        maximum=data["max_key_clients"], expected_revision=data["revision"], schedule=data["schedule"],
                    )
                    messages.success(request, "Wi-Fi key constraints saved.")
                    return redirect(psk_editor_url(identity.pk, legacy=legacy))
            elif action in {"generate", "manual"}:
                form = generate_form if action == "generate" else manual_form
                if form.is_valid():
                    data = form.cleaned_data
                    if action == "generate":
                        value = generate_form.generate_key()
                        event = PskEvent.Action.GENERATED
                    else:
                        value = data["key"]
                        event = PskEvent.Action.MANUAL
                    psk.save(
                        identity.pk, request.user, value, event, data["revision"],
                        email_after_deployment=data["email_after_deployment"],
                    )
                    if data["email_after_deployment"]:
                        messages.success(request, "Wi-Fi key saved. Email will wait for confirmed deployment.")
                    return redirect(psk_editor_url(identity.pk, legacy=legacy))
            else:
                return render(request, "400.html", status=400)
    except psk.PskError as exc:
        bound_form = {"constraints": constraints_form, "generate": generate_form, "manual": manual_form}.get(action)
        if bound_form is not None:
            bound_form.add_error(None, str(exc))
        else:
            error = str(exc)

    return {
        "credential": credential,
        "plaintext": plaintext,
        "events": credential.events.select_related("operator").order_by("-pk")[:8] if credential else (),
        "generate_form": generate_form,
        "manual_form": manual_form,
        "constraints_form": constraints_form,
        "can_email_key": identity.enabled and delivery.valid_recipient(identity.email) and delivery.delivery_available(),
        "error": error,
    }


@login_required
@never_cache
@sensitive_post_parameters("manual-key")
@require_http_methods(["GET", "HEAD", "POST"])
@transaction.atomic
def local_user_edit(request, pk=None, *, psk_only=False):
    require_operator(request)
    posted = request.method == "POST"
    identities = LocalIdentity.objects.select_for_update() if posted else LocalIdentity.objects.all()
    identity = get_object_or_404(identities, pk=pk) if pk is not None else None
    psk_enabled = identity is not None and identity.enabled
    action = request.POST.get("action", "" if psk_only else None) if posted else None
    if (psk_only or action is not None) and (identity is None or not request.user.is_superuser):
        raise PermissionDenied
    if action is not None:
        context = edit_user_psk(request, identity, action, legacy=psk_only)
        if not isinstance(context, dict):
            return context
    else:
        context = {}
    email_delivery = request.user.is_superuser and delivery.delivery_available()
    waiting_for_first_key = identity is None or not FortiGateKeyPlacement.objects.filter(
        local_key__identity=identity, deployed_revision__isnull=False,
    ).exists()
    pending_email = bool(identity and identity.first_key_email_recipient)
    can_request_email = request.user.is_superuser and (pending_email or email_delivery and waiting_for_first_key)
    form = LocalIdentityForm(
        request.POST if posted and action is None else None, instance=identity,
        can_request_email=can_request_email, delivery_enabled=email_delivery,
    )
    mode = "none"
    if form.is_bound:
        mode = request.POST.get("psk_mode", "generate" if request.POST.get("generate_psk") == "on" else "none")
        if mode not in {"none", "generate", "manual"}:
            form.add_error(None, "Select a valid Wi-Fi PSK option.")
    can_set_psk = identity is None and request.user.is_superuser
    if mode != "none" and not can_set_psk:
        raise PermissionDenied

    generation_form = None
    manual_key_form = None
    if can_set_psk:
        generation_form = PskGenerationSettingsForm(
            request.POST if mode == "generate" else None, prefix="psk", use_required_attribute=False,
        )
        manual_key_form = ManualKeySettingsForm(
            request.POST if mode == "manual" else None, prefix="manual", use_required_attribute=False,
        )

    if mode in {"generate", "manual"}:
        valid_user = form.is_valid()
        key_form = generation_form if mode == "generate" else manual_key_form
        valid_key = key_form.is_valid()
        if valid_user and valid_key:
            def save_key(record):
                if mode == "generate":
                    value, action = generation_form.generate_key(), PskEvent.Action.GENERATED
                else:
                    value, action = manual_key_form.cleaned_data["key"], PskEvent.Action.MANUAL
                psk.save(record.pk, request.user, value, action, expected_revision=0)
                record_activity(request.user, "Local user created", record.display_name)

            try:
                if save_form(form, request, "Local user and Wi-Fi PSK saved.", after_save=save_key):
                    return redirect(psk_editor_url(form.instance.pk))
            except psk.PskError as error:
                form.add_error(None, str(error))
    elif form.is_bound:
        previous_groups = list(identity.groups.values_list("pk", flat=True)) if identity else []

        def queue_affected_profiles(record):
            if form.has_changed():
                record_activity(request.user, "Local user saved" if identity else "Local user created", record.display_name)
                queue_profiles(active_policies().filter(
                    Q(local_group_id__in=previous_groups) | Q(local_group__identities=record),
                ))

        if save_form(form, request, "Local user saved.", after_save=queue_affected_profiles):
            return redirect("local_users")
    if identity and request.user.is_superuser and action is None:
        context = edit_user_psk(request, identity, None, legacy=psk_only)
    return render(request, "directory/local_edit.html", {
        **context,
        "identity": identity,
        "psk_enabled": psk_enabled,
        "show_psk_editor": identity is not None and request.user.is_superuser,
        "form": form, "title": "Edit local user" if identity else "Add local user",
        "has_groups": LocalGroup.objects.exists(),
        "generation_form": generation_form,
        "manual_key_form": manual_key_form,
        "psk_mode": mode,
    })


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def local_user_delete(request, pk):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied
    return deletion.confirm(
        request, queryset=LocalIdentity.objects.all(), pk=pk, label="local user", subject="username",
        description="This permanently removes the user, their group memberships, and their stored Wi-Fi key from TACO.",
        edit_route="local_user_edit", destination="local_users", placements=deletion.local_placements,
        delete=deletion.delete_local,
    )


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
