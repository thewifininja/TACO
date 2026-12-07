from django import forms
from django.contrib.auth.validators import UnicodeUsernameValidator

from taco.list_forms import OperatorListFilter

from .models import LocalGroup, LocalIdentity


class LocalIdentityForm(forms.ModelForm):
    username = forms.CharField(max_length=150, validators=[UnicodeUsernameValidator()])
    email_first_key = forms.BooleanField(label="Email the Wi-Fi key after its first FortiGate deployment", required=False)

    class Meta:
        model = LocalIdentity
        fields = ["username", "display_name", "email", "groups", "enabled"]
        widgets = {"groups": forms.CheckboxSelectMultiple}

    def __init__(self, *args, can_request_email=False, delivery_enabled=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.delivery_enabled = delivery_enabled
        if can_request_email:
            self.initial["email_first_key"] = bool(self.instance.first_key_email_recipient)
        else:
            self.fields.pop("email_first_key")

    def clean(self):
        data = super().clean()
        if data.get("email_first_key"):
            if not data.get("email"):
                self.add_error("email", "Enter an email address to send the Wi-Fi key.")
            elif not self.delivery_enabled and data["email"] != self.instance.first_key_email_recipient:
                self.add_error("email_first_key", "Enable Wi-Fi email delivery in Settings first.")
        return data

    def save(self, commit=True):
        recipient = self.instance.first_key_email_recipient
        if self.cleaned_data.get("email_first_key"):
            recipient = self.cleaned_data["email"]
        elif recipient != self.cleaned_data["email"] or (
            "email_first_key" in self.fields and "email_first_key_control" in self.data
        ):
            recipient = ""
        self.instance.first_key_email_recipient = recipient
        return super().save(commit=commit)


class LocalPreviewForm(forms.Form):
    group = forms.ModelChoiceField(
        queryset=LocalGroup.objects.all(),
        required=False,
        empty_label="All local users",
        label="Local group",
    )


class LocalUsersFilter(OperatorListFilter):
    def __init__(self, data, *, can_view_psk):
        columns = [
            ("email", "Filter users", [("", "All users"), ("present", "Has email"), ("missing", "No email")]),
            ("group", "Filter by group", [
                ("", "All groups"), ("none", "No groups"), *LocalGroup.objects.values_list("pk", "name"),
            ]),
            ("status", "Filter by status", [("", "All statuses"), ("enabled", "Enabled"), ("disabled", "Disabled")]),
        ]
        if can_view_psk:
            columns.append(("psk", "Filter by Wi-Fi PSK", [
                ("", "All key states"), ("available", "Available"),
                ("missing", "No key"), ("unavailable", "Unavailable"),
            ]))
        super().__init__(data, placeholder="Search users and groups", columns=columns)
