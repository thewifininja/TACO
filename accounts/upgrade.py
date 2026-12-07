from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from taco import local_upgrade

from .activity import record_activity
from .operators import require_administrator


@login_required
@never_cache
@require_http_methods(["GET", "HEAD", "POST"])
def updates(request):
    require_administrator(request)
    reason = local_upgrade.unavailable_reason()
    status = {} if reason else local_upgrade.read_status()
    if request.method == "POST":
        action = request.POST.get("action")
        if reason:
            messages.error(request, reason)
        elif status.get("state") in local_upgrade.RECOVERY_STATES:
            messages.error(request, "Check the current operation or recover the installation before retrying.")
        elif action == "check" or (action == "apply" and status.get("state") == "available"):
            try:
                local_upgrade.command(
                    [
                        "systemd-run", "--user", "--no-block", "--collect", "--unit=taco-local-upgrade",
                        str(local_upgrade.ROOT / "scripts/upgrade-local.sh"), action,
                    ],
                    "Could not start the update service. Check whether an operation is already running.",
                )
            except local_upgrade.UpgradeError as error:
                messages.error(request, str(error))
            else:
                if action == "apply":
                    record_activity(request.user, "Local upgrade requested", "TACO", administrator_only=True)
                messages.success(request, "Update operation queued. Refresh this page to see its progress.")
        else:
            messages.error(request, "Check GitHub for an update before installing it.")
        return redirect("local_updates")
    return render(request, "accounts/updates.html", {
        "reason": reason, "container": local_upgrade.is_container(), "status": status,
        "can_check": not reason and status.get("state") not in local_upgrade.RECOVERY_STATES,
    })
