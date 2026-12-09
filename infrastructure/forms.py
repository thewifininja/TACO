import json

from django import forms
from django.core import signing

from credentials.models import MAX_KEY_CLIENTS, KeyClientLimit
from directory.models import LocalGroup, RemoteUserGroup
from taco.schedule_forms import IntervalForm

from .key_schedules import schedule_choices
from .placement import ExistingGroup


class PlacementForm(forms.Form):
    inventory = forms.FileField(label="FortiGate inventory JSON", required=False)
    profile = forms.CharField(label="MPSK profile", max_length=100, required=False)
    approved_groups = forms.CharField(
        label="Approved existing groups", max_length=2000, required=False,
        help_text="Enter exact names separated by commas. Leave blank to plan only new groups.",
    )
    requested = forms.IntegerField(
        label="New keys to plan for", min_value=1, max_value=1_000_000,
        help_text="Count only keys you expect to add. The inventory already counts the keys on the FortiGate.",
    )
    vlan = forms.IntegerField(label="VLAN", min_value=1, max_value=4094)
    group_limit = forms.IntegerField(label="Keys per group", min_value=1)
    group_headroom = forms.IntegerField(label="Reserved slots per group", min_value=0, initial=0)
    max_profile_groups = forms.IntegerField(label="Effective group limit", min_value=1, max_value=10000)
    max_profile_keys = forms.IntegerField(label="Effective total key limit", min_value=1)
    prefix = forms.RegexField(
        r"^[A-Za-z0-9][A-Za-z0-9_-]{0,26}$", max_length=27, label="New group name prefix",
        required=False, help_text="For example, TACO-Students.",
    )
    allow_create = forms.BooleanField(label="Include proposed new groups", required=False)

    def __init__(self, *args, target_profile=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.target_profile = target_profile
        if target_profile is not None:
            del self.fields["inventory"]
            del self.fields["profile"]
            entries = target_profile.get("groups")
            self.fields["approved_groups"] = forms.MultipleChoiceField(
                label="Approved existing groups", required=False,
                choices=[(entry["name"], entry["name"]) for entry in (entries or ())],
                widget=forms.CheckboxSelectMultiple,
            )

    def sections(self):
        sections = [
            ("Inventory", ("inventory", "profile")),
            ("Keys and VLAN", ("requested", "vlan")),
            ("Capacity", ("group_limit", "group_headroom", "max_profile_groups", "max_profile_keys")),
            ("Group placement", ("approved_groups", "allow_create", "prefix")),
        ]
        return [
            (title, [self[name] for name in names])
            for title, names in sections if names[0] in self.fields
        ]

    def validate_limits(self, data):
        if data["group_headroom"] >= data["group_limit"]:
            self.add_error("group_headroom", "Reserve fewer slots than the group's key limit.")
        if data["allow_create"] and not data["prefix"]:
            self.add_error("prefix", "Enter a prefix for proposed groups.")

    def clean(self):
        data = super().clean()
        if self.errors:
            return data
        self.validate_limits(data)

        try:
            groups = (
                parse_groups(self.target_profile.get("groups"))
                if self.target_profile is not None else read_groups(data["inventory"], data["profile"])
            )
        except ValueError as error:
            self.add_error(None if self.target_profile is not None else "inventory", str(error))
            return data

        approved = (
            set(data["approved_groups"]) if self.target_profile is not None
            else {entry.strip() for entry in data["approved_groups"].split(",") if entry.strip()}
        )
        if approved - {group.name for group in groups}:
            self.add_error("approved_groups", "Each approved name must exist in the selected profile.")
        data["approved_names"] = approved
        data["groups"] = groups
        return data


POLICY_SETTINGS = (
    "vlan", "group_limit", "group_headroom", "max_profile_groups", "max_profile_keys",
    "approved_groups", "allow_create", "prefix", "client_limit_mode", "max_key_clients",
    "auto_provision_local", "deliver_new_remote_keys", "psk_schedule",
)


def policy_values(policy):
    return {name: getattr(policy, name) for name in POLICY_SETTINGS}


class DeploymentPolicyForm(PlacementForm):
    target_context = forms.CharField(widget=forms.HiddenInput)
    name = forms.CharField(label="Policy name", max_length=100)
    user_group = forms.ChoiceField(label="TACO user group")
    priority = forms.IntegerField(
        label="Priority", min_value=1, max_value=10000, initial=100,
        help_text="Lower numbers win when policies overlap. Ties block deployment.",
    )
    deliver_new_remote_keys = forms.BooleanField(label="Email new remote users after key deployment", required=False)
    auto_provision_local = forms.BooleanField(label="Automatically deploy new local Wi-Fi keys", required=False)

    client_limit_mode = forms.ChoiceField(
        label="Concurrent clients per key", choices=KeyClientLimit.choices,
        initial=KeyClientLimit.DEFAULT, required=False,
    )
    max_key_clients = forms.IntegerField(
        label="Maximum concurrent clients", min_value=1, max_value=MAX_KEY_CLIENTS, required=False,
    )

    psk_schedule = forms.ChoiceField(label="Wi-Fi access schedule", required=False)

    def __init__(self, *args, target, policy=None, **kwargs):
        self.target_context = [str(target.pk), target.origin, target.vdom, target.profile]
        initial = {"target_context": signing.dumps(self.target_context, salt="deployment-policy-target")}
        if policy:
            selection = (
                f"local:{policy.local_group_id}" if policy.local_group_id
                else f"remote:{policy.remote_group_id}"
            )
            initial.update({**policy_values(policy), "name": policy.name, "user_group": selection, "priority": policy.priority})
        super().__init__(*args, initial=initial, **kwargs)
        self.fields["psk_schedule"].choices = [("", "Always"), *schedule_choices([target], initial.get("psk_schedule"))]
        del self.fields["requested"]
        self.fields["approved_groups"].error_messages["invalid_choice"] = (
            "%(value)s is no longer available on the selected FortiGate profile. Review the current groups."
        )
        self.fields["user_group"].choices = [
            ("", "Select a TACO user group"),
            ("Local", [
                (f"local:{group.pk}", group.name) for group in LocalGroup.objects.all()
            ]),
            ("Remote", [
                (f"remote:{group.pk}", f"{group.connection.name} · {group.name}")
                for group in RemoteUserGroup.objects.select_related("connection").defer("connection__encrypted_key")
            ]),
        ]

    def show_advanced(self):
        fields = ("group_limit", "group_headroom", "max_profile_groups", "max_profile_keys",
                  "approved_groups", "allow_create", "prefix")
        return not self.initial.get("group_limit") or any(field in self.errors for field in fields)

    def clean_target_context(self):
        try:
            context = signing.loads(self.cleaned_data["target_context"], salt="deployment-policy-target")
        except signing.BadSignature:
            context = None
        if context != self.target_context:
            raise forms.ValidationError("The selected FortiGate profile changed. Reopen the policy form.")
        return context

    def clean(self):
        data = forms.Form.clean(self)
        if self.errors:
            return data
        if self.add_prefix("psk_schedule") not in self.data:
            data["psk_schedule"] = self.initial.get("psk_schedule", "")
        if self.add_prefix("client_limit_mode") not in self.data:
            data["client_limit_mode"] = self.initial.get("client_limit_mode", KeyClientLimit.DEFAULT)
            data["max_key_clients"] = self.initial.get("max_key_clients")
        else:
            data["client_limit_mode"] = data["client_limit_mode"] or KeyClientLimit.DEFAULT
        if data["client_limit_mode"] == KeyClientLimit.SPECIFIED:
            if data["max_key_clients"] is None:
                self.add_error("max_key_clients", "Enter the maximum number of clients for each key.")
        else:
            data["max_key_clients"] = None
        self.validate_limits(data)
        groups_by_name = {
            entry["name"]: entry for entry in (self.target_profile.get("groups") or ())
        }
        if any(groups_by_name[name]["vlan"] != data["vlan"] for name in data["approved_groups"]):
            self.add_error("approved_groups", "Choose groups on the policy VLAN.")
        if data["user_group"].startswith("local:"):
            data["deliver_new_remote_keys"] = False
        else:
            data["auto_provision_local"] = False
        return data


def read_groups(upload, name):
    if upload is None:
        return []
    if upload.size > 4 * 1024 * 1024:
        raise ValueError("Upload an inventory file smaller than 4 MiB.")
    try:
        inventory = json.loads(upload.read())
        if inventory["format"] != "taco-fortigate-inventory-v1":
            raise ValueError
        profiles = inventory["profiles"]
        if not isinstance(profiles, list) or any(not isinstance(profile, dict) for profile in profiles):
            raise ValueError
        matches = [profile for profile in profiles if profile["name"] == name] if name else profiles
    except (KeyError, TypeError, ValueError):
        raise ValueError("Upload JSON produced by TACO's FortiGate discovery command.") from None
    if len(matches) != 1:
        raise ValueError("Enter the exact name of one discovered MPSK profile.")
    return parse_groups(matches[0].get("groups"))


def parse_groups(entries):
    if not isinstance(entries, list):
        raise ValueError("The selected profile has no verified group inventory.")

    groups = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("The profile contains an invalid group entry.")
        label, vlan, used = entry.get("name"), entry.get("vlan"), entry.get("key_count")
        if not isinstance(label, str) or not label or label in seen:
            raise ValueError("Group names in the inventory must be unique and non-empty.")
        if type(used) is not int or used < 0:
            raise ValueError("A group key count is unknown. Verify capacity before planning.")
        if vlan is not None and (type(vlan) is not int or not 1 <= vlan <= 4094):
            raise ValueError("The profile contains an invalid group VLAN.")
        seen.add(label)
        groups.append(ExistingGroup(label, vlan, used))
    return groups


class RemovalThresholdForm(forms.Form):
    profile_scope = forms.CharField(widget=forms.HiddenInput)
    unlimited = forms.BooleanField(
        required=False, label="Unlimited",
        help_text="Turn off the count and percentage limits for this profile. Your limits are saved for when you turn Unlimited off.",
    )
    max_removals = forms.IntegerField(
        min_value=0, max_value=1_000_000, label="Removal count limit",
        help_text="With a limit of 5, a plan to remove 6 or more keys requires batch approval.",
    )
    max_percent = forms.IntegerField(
        min_value=0, max_value=100, label="Removal percentage limit (%)",
        help_text="TACO divides the number of proposed removals by the number of keys it manages that are currently present on this FortiGate profile.",
    )


class PreviewScheduleForm(IntervalForm):
    profile_scope = forms.CharField(widget=forms.HiddenInput)
    auto_apply = forms.BooleanField(label="Apply eligible remote key changes automatically", required=False)
    auto_replace = forms.BooleanField(label="Deploy replacements for managed Wi-Fi keys automatically", required=False)
    resume_auto_apply = forms.BooleanField(label="Resume automation after verifying live inventory", required=False)
