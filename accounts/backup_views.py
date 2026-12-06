from datetime import timedelta

import paramiko
from cryptography.exceptions import InvalidTag
from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.validators import RegexValidator, validate_ipv46_address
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
from .backup_storage import PORTS, parse_host_key, test_destination
from .models import BackupDestination, BackupJob, BackupSettings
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


class DestinationForm(forms.Form):
    protocol = forms.ChoiceField(choices=BackupDestination.Protocol.choices)
    host = forms.CharField(label="Server", max_length=253, help_text="Hostname or IP address.")
    port = forms.IntegerField(required=False, min_value=1, max_value=65535, help_text="Leave blank to use the standard port.")
    folder = forms.CharField(
        max_length=255, help_text="Enter an existing folder. For SMB, include the share name, for example Backups/TACO.",
    )
    username = forms.CharField(max_length=255)
    password = forms.CharField(max_length=512, strip=False, widget=forms.PasswordInput)
    host_key = forms.CharField(
        label="SFTP server public host key", max_length=4096, required=False,
        help_text="For SFTP only. Paste the OpenSSH public host key from your server to verify its identity.",
    )
    skip_host_key = forms.BooleanField(
        label="Skip SFTP host-key verification", required=False,
        help_text="For SFTP only. A server impersonating the destination could receive your password.",
    )

    def clean_host(self):
        host = self.cleaned_data["host"].lower()
        try:
            validate_ipv46_address(host)
        except forms.ValidationError:
            RegexValidator(
                r"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z",
                "Enter a hostname or IP address without a URL or port.",
            )(host)
        return host

    def clean(self):
        data = super().clean()
        protocol = data.get("protocol")
        if not protocol:
            return data
        data["port"] = data.get("port") or PORTS[protocol]
        folder = data.get("folder", "")
        if protocol == BackupDestination.Protocol.SMB:
            folder = folder.replace("\\", "/").strip("/")
            if not folder or any(char in folder for char in '<>:"|?*'):
                self.add_error("folder", "Enter an SMB share and optional subfolder.")
        if ".." in folder.split("/") or any(ord(char) < 32 for char in folder):
            self.add_error("folder", "Enter a folder without parent path segments or control characters.")
        if "folder" in data:
            data["folder"] = folder
        if protocol == BackupDestination.Protocol.SFTP and not data.get("skip_host_key"):
            try:
                key = parse_host_key(data.get("host_key", ""))
            except (ValueError, TypeError, paramiko.SSHException, paramiko.pkey.UnknownKeyType):
                self.add_error("host_key", "Enter a valid OpenSSH public host key for this server.")
            else:
                data["host_key"] = f"{key.get_name()} {key.get_base64()}"
        else:
            data["host_key"] = ""
        if protocol in {BackupDestination.Protocol.FTP, BackupDestination.Protocol.FTPS}:
            for field in ("username", "password"):
                if any(char in data.get(field, "") for char in "\r\n"):
                    self.add_error(field, "FTP credentials cannot contain line breaks.")
        return data


class RestoreForm(forms.Form):
    archive = forms.FileField(label="TACO backup file")
    passphrase = forms.CharField(max_length=256, strip=False, widget=forms.PasswordInput)


@login_required
@never_cache
@sensitive_post_parameters("passphrase", "password")
@sensitive_variables()
@require_http_methods(["GET", "HEAD", "POST"])
def backup_settings(request):
    require_administrator(request)
    config = BackupSettings.objects.select_related("destination").filter(pk=1).first()
    action = request.POST.get("action")
    current = config.destination if config else None
    initial = None
    if current:
        initial = {field: getattr(current, field) for field in (
            "protocol", "host", "port", "folder", "username", "host_key",
        )}
        initial["skip_host_key"] = current.protocol == BackupDestination.Protocol.SFTP and not current.host_key
    destination = DestinationForm(
        request.POST if action == "destination" else None,
        initial=initial,
    )
    manual = ManualBackupForm(request.POST if action == "create" else None)
    schedule = ScheduleForm(
        request.POST if action == "schedule" else None, initial={"interval": config.interval_hours if config else 0},
    )
    if manual.is_valid():
        BackupJob.objects.create(
            encrypted_passphrase=backups.seal(manual.cleaned_data["passphrase"]), destination=current,
        )
        record_activity(request.user, "Backup queued", "TACO", administrator_only=True)
        messages.success(request, "Backup queued. Refresh this page to download it when it is ready.")
        return redirect("backup_settings")
    if destination.is_valid():
        data = destination.cleaned_data
        location = {field: data[field] for field in ("protocol", "host", "port", "folder")}
        target = BackupDestination(**location, username=data["username"], host_key=data["host_key"])
        try:
            test_destination(target, data["password"])
        except BackupError as error:
            destination.add_error(None, str(error))
        else:
            with transaction.atomic():
                config, _ = BackupSettings.objects.select_for_update().get_or_create(pk=1)
                config.destination, _ = BackupDestination.objects.update_or_create(
                    **location, defaults={
                        "username": target.username,
                        "host_key": target.host_key,
                        "encrypted_password": backups.seal(data["password"], context=backups.DESTINATION_CONTEXT),
                    },
                )
                config.save(update_fields=["destination"])
                event = "Backup destination saved"
                if target.protocol == BackupDestination.Protocol.SFTP and not target.host_key:
                    event = "Backup destination saved without SFTP host-key verification"
                record_activity(request.user, event, "TACO", administrator_only=True)
            messages.success(request, "Connection tested and backup destination saved.")
            return redirect("backup_settings")
    if request.method == "POST" and action == "disconnect" and current:
        with transaction.atomic():
            config = BackupSettings.objects.select_for_update().get(pk=1)
            config.destination = None
            config.interval_hours = 0
            config.next_at = None
            config.encrypted_passphrase = b""
            config.save(update_fields=["destination", "interval_hours", "next_at", "encrypted_passphrase"])
            record_activity(request.user, "Backup destination disconnected", "TACO", administrator_only=True)
        messages.success(request, "Remote destination disconnected and the backup schedule turned off.")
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
        "manual": manual, "schedule": schedule, "config": config, "destination": destination,
        "jobs": BackupJob.objects.select_related("destination").order_by("-created_at")[:50],
        "external_destination": settings.BACKUP_DIR != settings.RECOVERY_STATE_DIR / "backups",
    })


@login_required
@never_cache
@require_safe
def download(request, pk):
    require_administrator(request)
    job = get_object_or_404(BackupJob.objects.select_related("destination"), pk=pk, status=BackupJob.Status.READY)
    try:
        opened = backups.download_archive(job) if job.destination_id else backups.archive_path(job).open("rb")
    except (BackupError, InvalidTag, OSError, ValueError):
        raise Http404("The backup file is unavailable.") from None
    return FileResponse(opened, as_attachment=True, filename=backups.archive_name(job), content_type="application/octet-stream")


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
