from uuid import uuid4

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core import signing
from django.db import transaction
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_POST

from accounts import smtp
from accounts.activity import record_activity
from accounts.models import SmtpSettings
from accounts.operators import require_administrator
from infrastructure.models import FortiGateKeyPlacement

from . import delivery
from .delivery_templates import DEMO_KEY, DEMO_NAME, render_message, validate_templates
from .models import PskDelivery, PskDeliverySettings, PskReplacementEmail


APPROVAL_SALT = "taco.wifi-delivery.manual.v1"


class DeliveryForm(forms.ModelForm):
    body = forms.CharField(label="Plain-text email", max_length=5000, widget=forms.Textarea(attrs={"rows": 7}))
    html_body = forms.CharField(
        label="HTML email", required=False, max_length=25000, widget=forms.Textarea(attrs={"rows": 12, "spellcheck": "false"}),
    )

    class Meta:
        model = PskDeliverySettings
        fields = ("subject", "body", "html_body", "enabled")
        labels = {"enabled": "Allow Wi-Fi key delivery"}

    def clean(self):
        data = super().clean()
        if {"subject", "body", "html_body"} <= data.keys():
            validate_templates(data["subject"], data["body"], data["html_body"])
        if data.get("enabled") and not SmtpSettings.objects.filter(pk=1).exists():
            self.add_error("enabled", "Save SMTP settings before enabling delivery.")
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
                    PskDelivery.objects.filter(status__in=[
                        PskDelivery.Status.QUEUED, PskDelivery.Status.SENDING,
                    ]).update(status=PskDelivery.Status.CANCELED)
                    PskReplacementEmail.objects.filter(
                        delivery__isnull=True, canceled_at__isnull=True,
                    ).update(canceled_at=timezone.now())
                record_activity(request.user, "Wi-Fi delivery settings saved", "Wi-Fi delivery", administrator_only=True)
                messages.success(request, "Wi-Fi delivery settings saved.")
                return redirect("psk_delivery_settings")
        preview = render_message(config, DEMO_NAME, DEMO_KEY) if not form.errors else None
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
    sample = render_message(config, DEMO_NAME, DEMO_KEY)
    try:
        smtp.send(relay, f"[Test] {sample.subject}", sample.text, relay.recipients, html_body=sample.html)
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
    preview = render_message(config, choices[0]["name"], DEMO_KEY) if choices else None
    return render(request, "credentials/delivery_manual.html", {
        "choices": choices, "preview": preview, "error": error, "enabled": bool(config and config.enabled),
        "back_url": reverse("remote_users" if remote else "local_users"),
    })
