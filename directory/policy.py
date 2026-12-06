from dataclasses import dataclass

from django.db.models import Exists, OuterRef, Value

from .models import Identity, LocalIdentity


@dataclass(frozen=True)
class Match:
    identity: Identity | LocalIdentity
    eligible: bool
    reason: str


def evaluate(run, *, group, org_unit, include_descendants, match_mode):
    group_members = set()
    if group:
        group_members = set(group.membership_set.values_list("identity_id", flat=True))

    org_units = set()
    if org_unit:
        org_units.add(org_unit.pk)
        if include_descendants:
            children = {}
            for unit_id, parent_id in run.org_units.values_list("pk", "parent_id"):
                children.setdefault(parent_id, []).append(unit_id)
            pending = [org_unit.pk]
            while pending:
                descendants = children.get(pending.pop(), [])
                org_units.update(descendants)
                pending.extend(descendants)

    results = []
    for identity in run.identities.managed().select_related("org_unit").order_by("email"):
        if identity.suspended:
            results.append(Match(identity, False, "Workspace account suspended"))
            continue

        conditions = {}
        if group:
            conditions["Direct group membership"] = identity.pk in group_members
        if org_unit:
            conditions["OU scope"] = identity.org_unit_id in org_units

        matched = [label for label, value in conditions.items() if value]
        missing = [label.lower() for label, value in conditions.items() if not value]
        eligible = bool(conditions) and (bool(matched) if match_mode == "any" else not missing)
        reason = " + ".join(matched) if eligible else "Missing " + " and ".join(missing)
        results.append(Match(identity, eligible, reason))
    return results


def evaluate_local(group):
    membership = Exists(group.identities.filter(pk=OuterRef("pk"))) if group else Value(True)
    results = []
    for identity in LocalIdentity.objects.annotate(matches_group=membership):
        if not identity.enabled:
            results.append(Match(identity, False, "Local user disabled"))
        elif not identity.matches_group:
            results.append(Match(identity, False, "Missing direct group membership"))
        else:
            reason = "Direct group membership" if group else "Enabled local user"
            results.append(Match(identity, True, reason))
    return results
