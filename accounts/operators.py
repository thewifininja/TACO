from django import forms
from django.contrib import messages
from django.contrib.auth import SESSION_KEY, get_user_model, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import PasswordChangeForm, UserCreationForm
from django.contrib.sessions.models import Session
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_safe

from taco.views import require_operator

from .activity import record_activity
from .models import KeyAccess


class KeyAccessForm(forms.ModelForm):
    enabled = forms.BooleanField(label="Account enabled", required=False, initial=True)

    class Meta:
        model = KeyAccess
        fields = ("reveal_local", "reset_local", "reveal_remote", "reset_remote")

    def clean(self):
        data = super().clean()
        if data.get("enabled") and not any(data.get(field) for field in self.Meta.fields):
            raise forms.ValidationError("Select at least one permission for an enabled operator.")
        return data


def require_administrator(request):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied


@login_required
@never_cache
@require_safe
def operators(request):
    require_administrator(request)
    other_admins = get_user_model().objects.filter(is_staff=True, is_superuser=True).exclude(pk=request.user.pk).order_by("username")
    accounts = KeyAccess.objects.filter(operator__is_superuser=False).select_related("operator").order_by("operator__username")
    return render(request, "accounts/operators.html", {"administrators": [request.user, *other_admins], "accounts": accounts})


@login_required
@never_cache
@sensitive_post_parameters("password1", "password2")
@require_http_methods(["GET", "HEAD", "POST"])
def operator_admin_new(request):
    require_administrator(request)
    form = UserCreationForm(request.POST if request.method == "POST" else None)
    if form.is_valid():
        try:
            with transaction.atomic():
                account = form.save(commit=False)
                account.is_staff = True
                account.is_superuser = True
                account.save()
                record_activity(request.user, "System administrator created", account.get_username(), administrator_only=True)
        except IntegrityError:
            form.add_error("username", "This username is already in use.")
        else:
            messages.success(request, "System administrator added.")
            return redirect("operators")
    return render(request, "accounts/operator_edit.html", {"user_form": form, "adding_administrator": True})


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def operator_admin_disable(request, pk):
    require_administrator(request)
    administrators = get_user_model().objects.filter(is_staff=True, is_superuser=True)
    account = get_object_or_404(administrators, pk=pk)
    error = ""
    if request.method == "POST":
        with transaction.atomic():
            active = {admin.pk: admin for admin in administrators.select_for_update().filter(is_active=True).order_by("pk")}
            if request.user.pk not in active:
                raise PermissionDenied
            if pk not in active:
                return redirect("operators")
            if len(active) == 1:
                error = "At least one system administrator must remain enabled."
            else:
                account = active[pk]
                account.is_active = False
                account.save(update_fields=["is_active"])
                # Django also rejects disabled accounts immediately on subsequent requests.
                sessions = Session.objects.filter(expire_date__gt=timezone.now())
                revoked = [session.pk for session in sessions.iterator() if session.get_decoded().get(SESSION_KEY) == str(pk)]
                Session.objects.filter(pk__in=revoked).delete()
                record_activity(request.user, "System administrator disabled", account.get_username(), administrator_only=True)
        if not error:
            if request.user.pk == pk:
                logout(request)
                return redirect("login")
            messages.success(request, "System administrator disabled.")
            return redirect("operators")
    return render(request, "accounts/operator_disable.html", {"account": account, "error": error})


@login_required
@never_cache
@sensitive_post_parameters("old_password", "new_password1", "new_password2")
@require_http_methods(["GET", "HEAD", "POST"])
def operator_password(request):
    require_administrator(request)
    form = PasswordChangeForm(request.user)
    if request.method == "POST":
        with transaction.atomic():
            account = get_user_model().objects.select_for_update().get(pk=request.user.pk)
            if not (account.is_active and account.is_staff and account.is_superuser):
                raise PermissionDenied
            form = PasswordChangeForm(account, request.POST)
            valid = form.is_valid()
            if valid:
                form.save()
                record_activity(account, "Administrator password changed", account.get_username(), administrator_only=True)
        if valid:
            update_session_auth_hash(request, account)
            messages.success(request, "Password changed.")
            return redirect("operators")
    return render(request, "accounts/operator_password.html", {"form": form})


@login_required
@never_cache
@sensitive_post_parameters("password1", "password2")
@require_http_methods(["GET", "HEAD", "POST"])
def operator_edit(request, pk=None):
    require_administrator(request)
    access = get_object_or_404(KeyAccess.objects.select_related("operator"), operator__is_superuser=False, pk=pk) if pk else None
    data = request.POST if request.method == "POST" else None
    user_form = UserCreationForm(data) if access is None else None
    permission_form = KeyAccessForm(data, instance=access, initial={"enabled": access.operator.is_active} if access else None)
    valid_user = user_form is None or user_form.is_valid()
    if permission_form.is_valid() and valid_user:
        try:
            with transaction.atomic():
                account = (
                    get_object_or_404(get_user_model().objects.select_for_update(), pk=access.operator_id, is_superuser=False)
                    if access else user_form.save(commit=False)
                )
                account.is_staff = True
                account.is_active = permission_form.cleaned_data["enabled"]
                account.save()
                grant = permission_form.save(commit=False)
                grant.operator = account
                grant.save()
                labels = [permission_form.fields[field].label for field in KeyAccessForm.Meta.fields if getattr(grant, field)]
                status = "Enabled" if account.is_active else "Disabled"
                record_activity(
                    request.user, "Operator access updated" if access else "Operator account created", account.get_username(),
                    detail=status + (" · " + ", ".join(labels) if labels else ""), administrator_only=True,
                )
        except IntegrityError:
            permission_form.add_error(None, "This account changed while you were editing. Reload and try again.")
        else:
            messages.success(request, "Operator access saved.")
            return redirect("operators")
    return render(request, "accounts/operator_edit.html", {"access": access, "user_form": user_form, "permission_form": permission_form})
