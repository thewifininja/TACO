from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import BooleanField, ExpressionWrapper, Q
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from taco.views import require_operator

from .models import FortiGateKeyRetirement


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def retirements(request):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied
    jobs = FortiGateKeyRetirement.objects.select_related("target").defer("target__encrypted_token")
    failed = jobs.filter(status=FortiGateKeyRetirement.Status.FAILED)
    if request.method == "POST":
        count = failed.update(status=FortiGateKeyRetirement.Status.QUEUED, error="")
        messages.success(request, f"Queued {count} key placements for another attempt.")
        return redirect("fortigate_retirements")
    return render(request, "infrastructure/key_retirements.html", {
        "page": Paginator(jobs.annotate(needs_review=ExpressionWrapper(
            Q(status=FortiGateKeyRetirement.Status.FAILED), output_field=BooleanField(),
        )).order_by("-needs_review", "target__name", "profile", "pk"), 50).get_page(request.GET.get("page")),
        "has_failures": failed.exists(),
    })
