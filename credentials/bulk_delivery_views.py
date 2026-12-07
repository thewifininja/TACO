import re
from collections import Counter
from itertools import batched

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core import signing
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.http import Http404
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from accounts.activity import record_activity
from taco.views import require_operator

from . import bulk_delivery, delivery
from .models import PskDelivery


SALT = "wifi-bulk-delivery"
LISTS = {"local": "local_users", "remote": "remote_users", "groups": "user_groups"}


def selection(post, kind):
    selected = post.get("selected_ids", "").split(",") if post.get("selected_ids") else post.getlist(
        "users" if kind == "local" else "records",
    )
    pattern = r"(local|remote):([1-9][0-9]{0,17})" if kind == "groups" else r"[1-9][0-9]{0,17}"
    if not selected or any(re.fullmatch(pattern, value) is None for value in selected):
        return []
    if kind == "groups":
        return sorted({(scope, int(pk)) for scope, pk in (value.split(":") for value in selected)})
    return sorted({int(value) for value in selected})


@login_required
@never_cache
@require_POST
def preview(request, kind):
    require_operator(request)
    if not request.user.is_superuser:
        raise PermissionDenied
    if kind not in LISTS:
        raise Http404
    approval = request.POST.get("approval")
    approve = request.POST.get("action") == "approve"
    if approval:
        try:
            payload = signing.loads(approval, salt=SALT, max_age=1800)
        except signing.BadSignature:
            messages.error(request, "This delivery preview expired. Select users or groups to start again.")
            return redirect(LISTS[kind])
        if payload["operator"] != request.user.pk or payload["kind"] != kind:
            raise PermissionDenied
        ids = payload["ids"]
    else:
        if approve:
            raise PermissionDenied
        ids = selection(request.POST, kind)
    if not ids:
        messages.error(request, "Select at least one user or group to preview delivery.")
        return redirect(LISTS[kind])

    def check():
        rows = bulk_delivery.review(kind, ids, lock=approve)
        return rows, bulk_delivery.digest(rows)

    available = delivery.delivery_available()
    if approve and available:
        with transaction.atomic():
            rows, fingerprint = check()
            if fingerprint == payload["digest"]:
                count = 0
                for batch in batched((row.job(request.user) for row in rows if row.placement), 1000):
                    PskDelivery.objects.bulk_create(batch)
                    count += len(batch)
                if count:
                    record_activity(
                        request.user, "Bulk Wi-Fi delivery queued", "Wi-Fi delivery",
                        detail=f"{count} key email(s)", administrator_only=True,
                    )
                    messages.success(request, f"Queued Wi-Fi key email for {count} user(s).")
                    return redirect("psk_delivery_settings")
            else:
                messages.warning(request, "Eligible recipients or key deployments changed. Review this updated preview.")
    else:
        approve = False
        rows, fingerprint = check()

    counts = Counter(row.status for row in rows)
    page = Paginator(rows, 50).get_page(request.POST.get("page"))
    approval = signing.dumps({
        "operator": request.user.pk, "kind": kind, "ids": ids, "digest": fingerprint,
    }, salt=SALT, compress=True)
    return render(request, "credentials/bulk_delivery.html", {
        "approval": approval, "counts": sorted(counts.items()), "ready": counts["Ready to send"],
        "available": available, "page": page, "list_route": LISTS[kind],
    })
