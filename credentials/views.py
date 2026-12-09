from uuid import UUID

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods, require_POST

from directory.models import DirectoryConnection, Identity, LocalIdentity
from taco.views import require_operator

from . import delivery, psk, remote_psk
from .forms import GeneratePskForm, KeyConstraintsForm, ManualPskForm, PskForm, PskGenerationSettingsForm
from .models import LocalPsk, PskEvent, RemotePsk


def require_key_permission(request, permission):
    require_operator(request)
    access = request.key_access
    if not request.user.is_superuser and not (access and getattr(access, permission)):
        raise PermissionDenied


@login_required
@never_cache
@require_POST
def reveal_local_psk(request, pk):
    require_key_permission(request, "reveal_local")

    identity = get_object_or_404(LocalIdentity, pk=pk)
    try:
        plaintext = psk.reveal(identity.pk, request.user)
    except psk.PskError as error:
        return JsonResponse({"error": str(error)}, status=409)
    return JsonResponse({"key": plaintext})


@login_required
@never_cache
@require_POST
def reveal_remote_psk(request, pk):
    require_key_permission(request, "reveal_remote")
    try:
        plaintext = remote_psk.reveal(pk, request.user)
    except RemotePsk.DoesNotExist:
        return JsonResponse({"error": "Remote key not found."}, status=404)
    except psk.PskError as error:
        return JsonResponse({"error": str(error)}, status=409)
    return JsonResponse({"key": plaintext})


def active_remote_user(pk):
    snapshot_identity = get_object_or_404(Identity.objects.select_related("run"), pk=pk)
    try:
        source_id = UUID(snapshot_identity.run.source)
    except ValueError:
        raise Http404 from None
    connection = get_object_or_404(
        DirectoryConnection.objects.defer("encrypted_key"), pk=source_id,
    )
    identity = remote_psk.active_identity(connection, snapshot_identity.external_id)
    if identity is None:
        raise Http404
    return identity, connection


@sensitive_variables("plaintext")
def confirm_reset(request, identity, credential, list_route, save, settings):
    form = PskForm(credential, request.POST if request.method == "POST" else None)
    if form.is_valid():
        generator = PskGenerationSettingsForm.from_saved(settings)
        if not generator.is_valid():
            form.add_error(None, "The saved Wi-Fi key generation settings need administrator review.")
        else:
            try:
                plaintext = generator.generate_key()
                save(plaintext, form.cleaned_data["revision"])
            except psk.PskError as error:
                form.add_error(None, str(error))
            else:
                messages.success(request, "Wi-Fi key reset in TACO. FortiGate deployment requires administrator approval.")
                return redirect(list_route)
    return render(request, "credentials/reset_psk.html", {
        "identity": identity, "form": form, "back_url": reverse(list_route),
    })


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def reset_local_psk(request, pk):
    require_key_permission(request, "reset_local")
    credential = get_object_or_404(
        LocalPsk.objects.select_related("identity").defer("ciphertext"), identity_id=pk, identity__enabled=True,
    )
    return confirm_reset(
        request, credential.identity, credential, "local_users",
        lambda value, revision: psk.save(pk, request.user, value, PskEvent.Action.RESET, revision), {},
    )


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def reset_remote_psk(request, pk):
    require_key_permission(request, "reset_remote")
    identity, connection = active_remote_user(pk)
    credential = get_object_or_404(RemotePsk.objects.defer("ciphertext"), connection=connection, external_id=identity.external_id)
    return confirm_reset(
        request, identity, credential, "remote_users",
        lambda value, revision: remote_psk.save(
            connection.pk, identity.external_id, request.user, value, PskEvent.Action.RESET, revision,
        ),
        connection.psk_generation_settings,
    )


@login_required
@never_cache
@sensitive_post_parameters("manual-key")
@sensitive_variables("plaintext")
@require_http_methods(["GET", "HEAD", "POST"])
def edit_remote_psk(request, pk):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied
    identity, connection = active_remote_user(pk)
    credential = RemotePsk.objects.filter(connection=connection, external_id=identity.external_id).defer("ciphertext").first()
    action = request.POST.get("action") if request.method == "POST" else None
    generate_form = GeneratePskForm(
        credential, request.POST if action == "generate" else None,
        initial=connection.psk_generation_settings, prefix="generate",
    )
    manual_form = ManualPskForm(credential, request.POST if action == "manual" else None, prefix="manual")
    editor_url = reverse("edit_remote_psk", args=[identity.pk])
    constraints_form = KeyConstraintsForm(
        credential, request.POST if action == "constraints" else None, prefix="constraints",
    ) if credential else None
    if action == "constraints":
        if constraints_form is None:
            return render(request, "400.html", status=400)
        if constraints_form.is_valid():
            data = constraints_form.cleaned_data
            try:
                remote_psk.save_constraints(
                    connection.pk, identity.external_id, request.user,
                    mode=None if data["client_limit_mode"] == "inherit" else data["client_limit_mode"],
                    maximum=data["max_key_clients"], expected_revision=data["revision"], schedule=data["schedule"],
                )
            except psk.PskError as error:
                constraints_form.add_error(None, str(error))
            else:
                messages.success(request, "Remote Wi-Fi key constraints saved.")
                return redirect(editor_url)
    elif request.method == "POST":
        if action not in {"generate", "manual"}:
            return render(request, "400.html", status=400)
        form = generate_form if action == "generate" else manual_form
        if form.is_valid():
            plaintext = form.generate_key() if action == "generate" else form.cleaned_data["key"]
            event = PskEvent.Action.GENERATED if action == "generate" else PskEvent.Action.MANUAL
            try:
                remote_psk.save(
                    connection.pk, identity.external_id, request.user, plaintext, event, form.cleaned_data["revision"],
                    email_after_deployment=form.cleaned_data["email_after_deployment"],
                )
            except psk.PskError as error:
                form.add_error(None, str(error))
            else:
                if form.cleaned_data["email_after_deployment"]:
                    messages.success(request, "Wi-Fi key saved. Email will wait for confirmed deployment.")
                else:
                    messages.success(request, "Remote Wi-Fi PSK saved.")
                return redirect(editor_url)
    return render(request, "credentials/remote_psk.html", {
        "identity": identity, "connection": connection, "credential": credential,
        "generate_form": generate_form, "manual_form": manual_form, "key_form_url": editor_url,
        "constraints_form": constraints_form,
        "can_email_key": delivery.valid_recipient(identity.email) and delivery.delivery_available(),
    })
