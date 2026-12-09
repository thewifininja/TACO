from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from .fortigate import DiscoveryError, discover_schedules
from .models import FortiGate
from .profile import fortigate_access


@sensitive_variables("token")
def read_schedules(target):
    with fortigate_access(target) as (token, ca_path):
        return discover_schedules(
            target.origin, target.vdom, token, ca_path,
            skip_certificate_validation=target.skip_certificate_validation,
        )


def scan(target):
    target.schedule_inventory = read_schedules(target)
    target.schedules_scanned_at = timezone.now()
    target.save(update_fields=["schedule_inventory", "schedules_scanned_at"])


def schedule_choices(targets, current):
    names = {}
    for target in targets:
        for name, kind in target.schedule_inventory.items():
            names.setdefault(name, []).append(f"{target.name} / {target.vdom}" if len(targets) > 1 else kind)
    options = [(name, f"{name} · {', '.join(labels)}") for name, labels in sorted(names.items())]
    if current and current not in names:
        options.append((current, f"{current} · Missing from the last scan"))
    return options


def override_choices(current):
    targets = list(FortiGate.objects.filter(schedules_scanned_at__isnull=False).only("name", "vdom", "schedule_inventory"))
    return schedule_choices(targets, current)


def require_live_names(target, names):
    requested = set(names) - {""}
    if requested:
        missing = requested - read_schedules(target).keys()
        if missing:
            raise DiscoveryError(f"FortiGate no longer reports these schedules: {', '.join(sorted(missing))}. Scan schedules and review the policy.")


def stored_names(group, entry):
    return group.get("key_schedules", {}).get(entry, [])


def schedule_matches(group, entry, schedule):
    observed = stored_names(group, entry)
    return observed == [schedule] if schedule else observed in ([], ["always"])


def set_entry_schedule(group, entry, names):
    if names:
        group.setdefault("key_schedules", {})[entry] = names
    elif "key_schedules" in group:
        group["key_schedules"].pop(entry, None)
        if not group["key_schedules"]:
            del group["key_schedules"]
