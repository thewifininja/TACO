from dataclasses import replace

from django.core import signing

from . import ownership, remote_apply, removal_guard
from .policy_preview import PolicyChange, policy_credentials, preview_policy, preview_profile


def build_sync_preview(target, policies, selected, rows, inventory, operator):
    if selected:
        credentials = policy_credentials(selected)
        plan = preview_policy(target, selected, rows, credentials, inventory)
        plans = [(selected, plan, credentials)]
        changes = []
    else:
        plans = preview_profile(target, policies, rows, inventory)
        changes = [PolicyChange(row.person, "Blocked", "Priority conflict.") for row in rows if row.winner is None]

    additions = []
    for policy, plan, credentials in plans:
        reviewed = list(ownership.proposals(target, policy, plan, credentials, inventory, operator))
        changes.extend(replace(change, policy=policy) for change in reviewed)
        if operator is not None and policy.remote_group_id:
            data = remote_apply.approval_data(target, policy, reviewed, operator, inventory, profile_plan=selected is None)
            if data:
                additions.append({
                    "policy": policy, "group": data["group"], "count": len(data["entries"]),
                    "approval": signing.dumps(data, salt=remote_apply.SALT),
                })

    removals = removal_guard.review(target, policies, rows, inventory, operator)
    changes.extend(change for change in removals.changes if selected is None or change.policy == selected)
    if selected is None:
        changes.sort(key=lambda change: (change.person.name.casefold(), change.person.source, change.action))
    return changes, additions, removals

