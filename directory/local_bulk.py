from django import forms
from django.core import signing
from django.db import transaction

from accounts.activity import record_activity
from credentials import psk
from credentials.models import LocalPsk, PskEvent
from infrastructure.preview_events import active_policies, queue_profiles

from .models import LocalGroup, LocalIdentity


class BulkSelectionForm(forms.Form):
    users = forms.ModelMultipleChoiceField(queryset=LocalIdentity.objects.all())


class BulkGroupsForm(forms.Form):
    groups = forms.ModelMultipleChoiceField(
        queryset=LocalGroup.objects.all(), widget=forms.CheckboxSelectMultiple,
    )


class BulkEditError(Exception):
    pass


SELECTION_SALT = "directory.local-user-bulk"


def key_revisions(users):
    return dict(LocalPsk.objects.filter(identity__in=users).values_list("identity_id", "revision"))


def sign_selection(users, operator):
    revisions = key_revisions(users)
    return signing.dumps({
        "operator": str(operator.pk),
        "users": [[user.pk, user.enabled, revisions.get(user.pk, 0)] for user in users],
    }, salt=SELECTION_SALT)


def read_selection(token, operator):
    try:
        selection = signing.loads(token, salt=SELECTION_SALT, max_age=1800)
    except signing.BadSignature:
        raise BulkEditError("This selection expired or is invalid. Select the users again.") from None
    if selection["operator"] != str(operator.pk):
        raise BulkEditError("This selection belongs to another operator. Select the users again.")
    return {pk: (enabled, revision) for pk, enabled, revision in selection["users"]}


@transaction.atomic
def apply_bulk_edit(selection, action, operator, *, groups=None, generator=None, replace=False):
    selected = LocalIdentity.objects.filter(pk__in=selection)
    users = list(selected.select_for_update().order_by("pk"))
    if len(users) != len(selection):
        raise BulkEditError("The selection changed. Select the users again.")

    if action in {"enable", "disable"}:
        enabled = action == "enable"
        changed_users = [user.pk for user in users if user.enabled != enabled]
        changed = selected.filter(pk__in=changed_users).update(enabled=enabled)
        if changed:
            record_activity(operator, "Local users enabled" if enabled else "Local users disabled", f"{changed} users")
            queue_profiles(active_policies().filter(local_group__identities__in=changed_users))
        return f"{changed} local user(s) {'enabled' if enabled else 'disabled'}."

    if action in {"add_groups", "remove_groups"}:
        group_ids = [group.pk for group in groups]
        locked_groups = list(LocalGroup.objects.select_for_update().filter(pk__in=group_ids).order_by("pk"))
        if len(locked_groups) != len(group_ids):
            raise BulkEditError("A selected group changed. Review the group selection and try again.")
        affected_groups = set()
        for user in users:
            current = set(user.groups.filter(pk__in=group_ids).values_list("pk", flat=True))
            if action == "add_groups":
                user.groups.add(*locked_groups)
                affected_groups.update(set(group_ids) - current)
            else:
                user.groups.remove(*locked_groups)
                affected_groups.update(current)
        if affected_groups:
            record_activity(operator, "Local group membership changed", f"{len(affected_groups)} groups")
            queue_profiles(active_policies().filter(local_group_id__in=affected_groups))
        return f"Group membership updated for {len(users)} selected user(s)."

    revisions = key_revisions(users)
    if any(selection[user.pk] != (user.enabled, revisions.get(user.pk, 0)) for user in users):
        raise BulkEditError("A selected user’s status or key changed. Select the users again before generating keys.")
    generated = 0
    for user in users:
        revision = revisions.get(user.pk, 0)
        if user.enabled and (replace or not revision):
            psk.save(user.pk, operator, generator.generate_key(), PskEvent.Action.GENERATED, revision)
            generated += 1
    return f"{generated} Wi-Fi key(s) generated. {len(users) - generated} selected user(s) skipped."
