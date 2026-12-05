from django import forms
from django.contrib.auth.validators import UnicodeUsernameValidator

from taco.list_forms import OperatorListFilter

from .models import LocalGroup, LocalIdentity


class LocalIdentityForm(forms.ModelForm):
    username = forms.CharField(max_length=150, validators=[UnicodeUsernameValidator()])

    class Meta:
        model = LocalIdentity
        fields = ["username", "display_name", "email", "groups", "enabled"]
        widgets = {"groups": forms.CheckboxSelectMultiple}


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
