from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.views import LoginView
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import DatabaseError, connection
from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_safe
from django.views.decorators.cache import never_cache
from django.utils.decorators import method_decorator

from accounts.setup import setup_required


class OperatorAuthenticationForm(AuthenticationForm):
    def confirm_login_allowed(self, user):
        super().confirm_login_allowed(user)
        if not user.is_staff:
            raise ValidationError(self.error_messages["invalid_login"], code="invalid_login")


class OperatorLogin(LoginView):
    authentication_form = OperatorAuthenticationForm

    @method_decorator(never_cache)
    def dispatch(self, request, *args, **kwargs):
        if setup_required():
            return redirect("setup")
        return super().dispatch(request, *args, **kwargs)


def require_operator(request):
    if not request.user.is_active or not request.user.is_staff:
        raise PermissionDenied


@require_safe
def health(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
    except DatabaseError:
        return HttpResponse("Unavailable\n", status=503, content_type="text/plain")
    return HttpResponse("OK\n", content_type="text/plain")


def csrf_failure(request, reason=""):
    return render(request, "403.html", status=403)
