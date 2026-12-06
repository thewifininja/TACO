from datetime import timedelta

from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods, require_safe

from . import backups
from .activity import record_activity
from .backup_data import restore_backup
from .backup_file import BackupError
from .models import BackupJob, BackupSettings
from .operators import require_administrator
from .setup import local_setup_allowed, setup_required


class ManualBackupForm(forms.Form):
    passphrase = forms.CharField(min_length=12, max_length=256, strip=False, widget=forms.PasswordInput)


class ScheduleForm(forms.Form):
    interval = forms.TypedChoiceField(
        label="Schedule", choices=[(0, "Off"), (24, "Daily"), (168, "Weekly")], coerce=int,
    )
    passphrase = forms.CharField(
        label="Scheduled backup passphrase", required=False, min_length=12, max_length=256,
        strip=False, widget=forms.PasswordInput,
    )


class RestoreForm(forms.Form):
    archive = forms.FileField(label="TACO backup file")
    passphrase = forms.CharField(max_length=256, strip=False, widget=forms.PasswordInput)


@login_required
@never_cache
@sensitive_post_parameters("passphrase")
@sensitive_variables()
@require_http_methods(["GET", "HEAD", "POST"])
def backup_settings(request):
    require_administrator(request)
    config = BackupSettings.objects.filter(pk=1).first()
    action = request.POST.get("action")
    manual = ManualBackupForm(request.POST if action == "create" else None)
    schedule = ScheduleForm(
        request.POST if action == "schedule" else None, initial={"interval": config.interval_hours if config else 0},
    )
    if manual.is_valid():
        BackupJob.objects.create(encrypted_passphrase=backups.seal(manual.cleaned_data["passphrase"]))
        record_activity(request.user, "Backup queued", "TACO", administrator_only=True)
        messages.success(request, "Backup queued. Refresh this page to download it when it is ready.")
        return redirect("backup_settings")
    if schedule.is_valid():
        with transaction.atomic():
            config, _ = BackupSettings.objects.select_for_update().get_or_create(pk=1)
            interval, passphrase = schedule.cleaned_data["interval"], schedule.cleaned_data["passphrase"]
            if interval and not (passphrase or config.encrypted_passphrase):
                schedule.add_error("passphrase", "Enter a passphrase to encrypt scheduled backups.")
            else:
                config.interval_hours = interval
                config.next_at = timezone.now() + timedelta(hours=interval) if interval else None
                if not interval:
                    config.encrypted_passphrase = b""
                elif passphrase:
                    config.encrypted_passphrase = backups.seal(passphrase)
                config.save()
                record_activity(request.user, "Backup schedule saved", "TACO", administrator_only=True)
                return redirect("backup_settings")
    if request.method == "POST" and action == "resume" and config and config.recovery_paused:
        pending = settings.RECOVERY_STATE_DIR / "keys.pending.json"
        if pending.exists():
            try:
                pending.replace(settings.RECOVERY_STATE_DIR / "keys.json")
            except OSError:
                messages.error(request, "Recovery storage is unavailable. Background work is still paused.")
                return redirect("backup_settings")
        BackupSettings.objects.filter(pk=1).update(recovery_paused=False)
        record_activity(request.user, "Background work resumed after restore", "TACO", administrator_only=True)
        return redirect("backup_settings")
    return render(request, "accounts/backups.html", {
        "manual": manual, "schedule": schedule, "config": config,
        "jobs": BackupJob.objects.order_by("-created_at")[:50],
        "external_destination": settings.BACKUP_DIR != settings.RECOVERY_STATE_DIR / "backups",
    })


@login_required
@never_cache
@require_safe
def download(request, pk):
    require_administrator(request)
    job = get_object_or_404(BackupJob, pk=pk, status=BackupJob.Status.READY)
    path = backups.archive_path(job)
    try:
        opened = path.open("rb")
    except OSError:
        raise Http404("The backup file is unavailable.") from None
    return FileResponse(opened, as_attachment=True, filename=path.name, content_type="application/octet-stream")


@never_cache
@sensitive_post_parameters("passphrase")
@sensitive_variables()
@require_http_methods(["GET", "HEAD", "POST"])
def restore(request):
    if not setup_required():
        raise Http404
    if not local_setup_allowed(request):
        return render(request, "registration/setup_local_only.html", status=403)
    form = RestoreForm(request.POST or None, request.FILES or None)
    if form.is_valid():
        try:
            restore_backup(form.cleaned_data["archive"], form.cleaned_data["passphrase"])
        except BackupError as error:
            form.add_error(None, str(error))
        else:
            messages.success(request, "Backup restored. Sign in with your previous administrator account.")
            return redirect("login")
    return render(request, "registration/restore.html", {"form": form})
