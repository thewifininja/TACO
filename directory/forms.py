from django import forms
from django.core.exceptions import ValidationError

from .models import DirectoryGroup, OrgUnit


class PreviewForm(forms.Form):
    revision = forms.IntegerField(widget=forms.HiddenInput)
    group = forms.ModelChoiceField(
        queryset=DirectoryGroup.objects.none(),
        to_field_name="external_id",
        required=False,
        empty_label="No group condition",
        label="Direct group membership",
    )
    org_unit = forms.ModelChoiceField(
        queryset=OrgUnit.objects.none(),
        to_field_name="external_id",
        required=False,
        empty_label="No OU condition",
        label="Organizational unit",
    )
    include_descendants = forms.BooleanField(required=False, label="Include child OUs")
    match_mode = forms.ChoiceField(
        choices=(("all", "Match all selected conditions"), ("any", "Match any selected condition")),
        label="Match logic",
        initial="all",
    )

    def __init__(self, run, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.run = run
        self.fields["revision"].initial = run.pk
        self.fields["group"].queryset = run.groups.order_by("name", "email", "external_id")
        self.fields["org_unit"].queryset = run.org_units.order_by("path")

    def clean(self):
        data = super().clean()
        if data.get("revision") != self.run.pk:
            raise ValidationError("The directory has changed. Reload this page and select the rule again.")
        if not self.errors and not (data.get("group") or data.get("org_unit")):
            raise ValidationError("Select a group, an organizational unit, or both.")
        return data
