from uuid import uuid4

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core import signing
from django.core.exceptions import ValidationError
from django.db import transaction
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods, require_POST

from accounts import smtp
from accounts.activity import record_activity
from accounts.models import SmtpSettings
from accounts.operators import require_administrator
from infrastructure.models import FortiGateKeyPlacement

from . import delivery, psk
from .models import PskDelivery, PskDeliverySettings


APPROVAL_SALT = "taco.wifi-delivery.manual.v1"


class DeliveryForm(forms.ModelForm):
    body = forms.CharField(max_length=5000, widget=forms.Textarea(attrs={"rows": 8}))

    class Meta:
        model = PskDeliverySettings
        fields = ("subject", "body", "enabled")
        labels = {"enabled": "Allow Wi-Fi key delivery"}

    def clean(self):
        data = super().clean()
        if "subject" in data and "body" in data:
            delivery.validate_templates(data["subject"], data["body"])
        if data.get("enabled") and not SmtpSettings.objects.filter(pk=1, base_url__startswith="https://").exists():
            self.add_error("enabled", "Save SMTP settings with a recipient-accessible HTTPS address before enabling delivery.")
        return data


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def settings_page(request):
    require_administrator(request)
    posted = request.method == "POST"
    with transaction.atomic():
        settings = PskDeliverySettings.objects.filter(pk=1)
        if posted:
            settings = settings.select_for_update()
        config = settings.first() or PskDeliverySettings(pk=1)
        form = DeliveryForm(request.POST if posted else None, instance=config)
        if form.is_valid():
            if request.POST.get("action") == "preview":
                config = form.save(commit=False)
            else:
                config = form.save()
                if not config.enabled:
                    PskDelivery.objects.filter(redeemed_at__isnull=True, status__in=[
                        PskDelivery.Status.QUEUED, PskDelivery.Status.SENDING, PskDelivery.Status.SENT,
                    ]).update(status=PskDelivery.Status.CANCELED)
                record_activity(request.user, "Wi-Fi delivery settings saved", "Wi-Fi delivery", administrator_only=True)
                messages.success(request, "Wi-Fi delivery settings saved.")
                return redirect("psk_delivery_settings")
        preview = delivery.render_message(config, delivery.DEMO_NAME, delivery.DEMO_LINK) if not form.errors else None
    jobs = PskDelivery.objects.order_by("-created_at")[:30]
    return render(request, "credentials/delivery_settings.html", {"form": form, "preview": preview, "jobs": jobs})


@login_required
@never_cache
@require_POST
def test_email(request):
    require_administrator(request)
    config = PskDeliverySettings.objects.filter(pk=1).first() or PskDeliverySettings()
    relay = SmtpSettings.objects.filter(pk=1).first()
    if relay is None or not relay.recipients:
        messages.error(request, "Save SMTP settings with at least one test recipient first.")
        return redirect("psk_delivery_settings")
    subject, body = delivery.render_message(config, delivery.DEMO_NAME, delivery.DEMO_LINK)
    try:
        smtp.send(relay, f"[Test] {subject}", body, relay.recipients)
    except smtp.SmtpDeliveryError as error:
        messages.error(request, str(error))
        record_activity(request.user, "Wi-Fi delivery test failed", "Wi-Fi delivery", administrator_only=True, status="failed")
    else:
        messages.success(request, "Test email accepted by the SMTP server.")
        record_activity(request.user, "Wi-Fi delivery test sent", "Wi-Fi delivery", administrator_only=True)
    return redirect("psk_delivery_settings")


@login_required
@never_cache
@sensitive_post_parameters("approval")
@require_http_methods(["GET", "HEAD", "POST"])
def manual(request, pk, *, remote):
    require_administrator(request)
    placements = FortiGateKeyPlacement.objects.filter(
        **{"remote_key_id" if remote else "local_key_id": pk},
    ).select_related("target", "policy").order_by("target__name", "pk")
    config, _ = delivery.get_config()
    choices = []
    error = ""
    approved = None
    if request.method == "POST":
        try:
            raw = request.POST.get("approval", "")
            if len(raw) <= 2000:
                approved = signing.loads(raw, salt=APPROVAL_SALT, max_age=600)
        except signing.BadSignature:
            pass
        error = "The delivery approval expired or the key, address, or settings changed. Review it again."
    if config and config.enabled:
        for placement in placements:
            current = delivery.placement_recipient(placement)
            if current is None:
                continue
            credential, identity = current
            contents = [request.user.pk, placement.pk, credential.revision, identity.email, config.updated_at.isoformat()]
            if isinstance(approved, list) and len(approved) == 2 and contents == approved[1]:
                with transaction.atomic():
                    _, created = PskDelivery.objects.get_or_create(pk=approved[0], defaults={
                        "placement": placement, "revision": credential.revision, "recipient": identity.email,
                        "requested_by": request.user,
                    })
                    if created:
                        record_activity(request.user, "Wi-Fi delivery queued", placement.target.name, administrator_only=True)
                messages.success(request, "Wi-Fi delivery queued.")
                return redirect("psk_delivery_settings")
            choices.append({
                "placement": placement, "recipient": identity.email, "name": identity.display_name,
                "approval": signing.dumps([str(uuid4()), contents], salt=APPROVAL_SALT),
            })
    preview = delivery.render_message(config, choices[0]["name"], delivery.DEMO_LINK) if choices else None
    return render(request, "credentials/delivery_manual.html", {
        "choices": choices, "preview": preview, "error": error, "enabled": bool(config and config.enabled),
        "back_url": reverse("remote_users" if remote else "local_users"),
    })


@never_cache
@sensitive_post_parameters("token")
@sensitive_variables("plaintext", "token")
@require_http_methods(["GET", "HEAD", "POST"])
def retrieve(request):
    plaintext = None
    invalid = request.method == "POST"
    if invalid and request.is_secure():
        token = request.POST.get("token", "")
        if 0 < len(token) <= 512:
            try:
                plaintext = delivery.redeem(token)
            except (psk.PskError, ValidationError):
                pass
    response = render(request, "credentials/delivery_retrieve.html", {
        "plaintext": plaintext, "invalid": invalid and not plaintext,
    }, status=410 if invalid and not plaintext else 200)
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    return response
