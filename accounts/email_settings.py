import re
from urllib.parse import urlsplit

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_POST

from infrastructure.models import FortiGateRemovalAlert

from . import smtp
from .activity import record_activity
from .models import SmtpSettings
from .operators import require_administrator


class SmtpForm(forms.ModelForm):
    port = forms.IntegerField(min_value=1, max_value=65535, initial=587)
    password = forms.CharField(required=False, max_length=1024, strip=False, widget=forms.PasswordInput)
    recipients = forms.CharField(
        label="Administrator email addresses", max_length=4096, required=False, widget=forms.Textarea(attrs={"rows": 3}),
        help_text="Used for removal alerts and test emails. Separate addresses with commas or new lines.",
    )
    base_url = forms.URLField(
        label="TACO base URL", max_length=255, assume_scheme="https", required=False,
        help_text="Required for removal alert links. Use the address administrators open in their browsers.",
    )
    enabled = forms.BooleanField(label="Email administrators about removal holds", required=False)

    class Meta:
        model = SmtpSettings
        fields = ("host", "port", "security", "username", "password", "sender", "recipients", "base_url", "enabled")
        labels = {"host": "SMTP server", "sender": "From address", "username": "SMTP username", "security": "Connection security"}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.saved_auth = tuple(getattr(self.instance, field) for field in ("host", "port", "security", "username"))

    def clean_host(self):
        host = self.cleaned_data["host"]
        if not re.fullmatch(r"[A-Za-z0-9.:-]+", host) or not any(character.isalnum() for character in host):
            raise forms.ValidationError("Enter the SMTP hostname or IP address.")
        return host

    def clean_base_url(self):
        value = self.cleaned_data["base_url"]
        if not value:
            return ""
        url = urlsplit(value)
        if url.scheme not in {"https", "http"} or url.username or url.password or url.query or url.fragment:
            raise forms.ValidationError("Enter an HTTP or HTTPS base URL without credentials, query, or fragment.")
        return value.rstrip("/")

    def clean_recipients(self):
        recipients = [address.strip() for address in re.split(r"[,\n]", self.cleaned_data["recipients"]) if address.strip()]
        for address in recipients:
            validate_email(address)
        return list(dict.fromkeys(recipients))

    def clean(self):
        data = super().clean()
        auth = tuple(data.get(field) for field in ("host", "port", "security", "username"))
        if data.get("password") and not data.get("username"):
            self.add_error("username", "Enter a username to use an SMTP password.")
        if data.get("username") and not data.get("password") and not (
            self.instance.encrypted_password and auth == self.saved_auth
        ):
            self.add_error("password", "Enter the SMTP password for this connection.")
        if data.get("enabled"):
            if data.get("recipients") == []:
                self.add_error("recipients", "Enter at least one administrator email address for removal alerts.")
            if data.get("base_url") == "":
                self.add_error("base_url", "Enter the address to use in removal alert links.")
        return data


@login_required
@never_cache
@sensitive_post_parameters("password")
@require_http_methods(["GET", "HEAD", "POST"])
def email_settings(request):
    require_administrator(request)
    posted = request.method == "POST"
    with transaction.atomic():
        configs = SmtpSettings.objects.select_for_update() if posted else SmtpSettings.objects
        config = configs.filter(pk=1).first() or SmtpSettings(pk=1)
        configured = not config._state.adding
        form = SmtpForm(request.POST if posted else None, instance=config, initial={"recipients": "\n".join(config.recipients)})
        if form.is_valid():
            config = form.save(commit=False)
            if not config.username:
                config.encrypted_password = b""
            elif form.cleaned_data["password"]:
                config.encrypted_password = smtp.encrypt_password(form.cleaned_data["password"])
            try:
                with transaction.atomic():
                    config.save(force_insert=not configured)
                    if not config.enabled:
                        FortiGateRemovalAlert.objects.exclude(fingerprint="").update(
                            fingerprint="", removal_count=0, next_attempt_at=None, attempts=0, preview=None,
                        )
                    record_activity(request.user, "Email settings saved", "SMTP", administrator_only=True)
            except IntegrityError:
                form.add_error(None, "Email settings changed in another session. Reload and try again.")
            else:
                messages.success(request, "Email settings saved.")
                return redirect("email_settings")
    return render(request, "accounts/email_settings.html", {"form": form, "configured": configured})


@login_required
@never_cache
@require_POST
def email_test(request):
    require_administrator(request)
    config = SmtpSettings.objects.filter(pk=1).first()
    if config is None or not config.recipients:
        messages.error(request, "Save email settings with at least one administrator address before sending a test.")
        return redirect("email_settings")
    try:
        smtp.send(config, "TACO email test", "TACO can reach the configured mail server.", config.recipients)
    except smtp.SmtpDeliveryError as error:
        messages.error(request, str(error))
        record_activity(request.user, "Test email failed", "SMTP", administrator_only=True, status="failed")
    else:
        messages.success(request, "Test email accepted by the SMTP server.")
        record_activity(request.user, "Test email sent", "SMTP", administrator_only=True)
    return redirect("email_settings")
