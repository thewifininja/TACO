from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods, require_POST

from directory.models import LocalIdentity
from taco.views import require_operator

from . import psk
from .forms import GeneratePskForm, ManualPskForm
from .models import LocalPsk, PskEvent


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def local_psk(request, pk):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied

    identity = get_object_or_404(LocalIdentity, pk=pk)
    credential = LocalPsk.objects.filter(identity=identity).defer("ciphertext").first()
    action = request.POST.get("action") if request.method == "POST" else None
    generate_form = GeneratePskForm(credential, request.POST if action == "generate" else None, prefix="generate")
    manual_form = ManualPskForm(credential, request.POST if action == "manual" else None, prefix="manual")
    plaintext = None
    error = None

    try:
        if request.method == "POST":
            if action == "reveal":
                plaintext = psk.reveal(identity.pk, request.user)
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
                    psk.save(identity.pk, request.user, value, event, data["revision"])
                    return redirect("local_psk", pk=identity.pk)
            else:
                return render(request, "400.html", status=400)
    except psk.PskError as exc:
        error = str(exc)

    return render(request, "credentials/local_psk.html", {
        "identity": identity,
        "credential": credential,
        "plaintext": plaintext,
        "events": credential.events.select_related("operator").order_by("-pk")[:8] if credential else (),
        "generate_form": generate_form,
        "manual_form": manual_form,
        "error": error,
    })


@login_required
@never_cache
@require_POST
def reveal_local_psk(request, pk):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied

    identity = get_object_or_404(LocalIdentity, pk=pk)
    try:
        plaintext = psk.reveal(identity.pk, request.user)
    except psk.PskError as error:
        return JsonResponse({"error": str(error)}, status=409)
    return JsonResponse({"key": plaintext})
