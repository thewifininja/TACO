from django.conf import settings
from django.contrib.auth import get_user_model, login
from django.contrib.auth.forms import UserCreationForm
from django.db import transaction
from django.http.request import split_domain_port
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from .models import AdministratorSetup


def setup_required():
    return (
        not AdministratorSetup.objects.filter(pk=1, completed=True).exists()
        and not get_user_model().objects.filter(is_staff=True).exists()
    )


def local_setup_allowed(request):
    host, _ = split_domain_port(request.get_host())
    return (
        settings.TLS_MODE == "direct"
        and request.is_secure()
        and settings.BIND_IP == "127.0.0.1"
        and host in {"localhost", "127.0.0.1"}
    )


@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def provision_administrator(request):
    if not setup_required():
        return redirect("login")
    if not local_setup_allowed(request):
        return render(request, "registration/setup_local_only.html", status=403)

    form = UserCreationForm(request.POST if request.method == "POST" else None)
    if form.is_valid():
        with transaction.atomic():
            state = AdministratorSetup.objects.select_for_update().get(pk=1)
            if state.completed or get_user_model().objects.filter(is_staff=True).exists():
                return redirect("login")

            account = form.save(commit=False)
            account.is_staff = True
            account.is_superuser = True
            account.save()
            state.completed = True
            state.save(update_fields=["completed"])

        login(request, account)
        return redirect("dashboard")

    return render(request, "registration/setup.html", {"form": form})
