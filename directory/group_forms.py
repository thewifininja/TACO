from django import forms
from .forms import PreviewForm

from .models import DirectoryConnection, LocalGroup, RemoteUserGroup


class GroupTypeForm(forms.Form):
    group_type = forms.ChoiceField(
        label="Group type",
        choices=[("", "Select a group type"), ("local", "Local"), ("remote", "Remote")],
    )


class LocalGroupForm(forms.ModelForm):
    class Meta:
        model = LocalGroup
        fields = ["name"]


class RemoteSourceChoice(forms.ModelChoiceField):
    def label_from_instance(self, connection):
        return f"{connection.name} · {connection.get_provider_display()}"


class RemoteUserGroupForm(forms.ModelForm):
    connection = RemoteSourceChoice(
        label="Remote user source",
        queryset=DirectoryConnection.objects.defer("encrypted_key"),
        empty_label="Select a source",
    )

    class Meta:
        model = RemoteUserGroup
        fields = ["name", "connection"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not self.instance._state.adding:
            self.fields["connection"].disabled = True


class RemoteMembershipRuleForm(PreviewForm):
    def __init__(self, snapshot, rule, *args, **kwargs):
        super().__init__(snapshot, *args, **kwargs)
        del self.fields["match_mode"]
        if rule:
            self.fields["group"].initial = rule.source_group_id
            self.fields["org_unit"].initial = rule.source_ou_id
            self.fields["include_descendants"].initial = rule.include_descendants

    def clean(self):
        data = super().clean()
        if data.get("group") and data.get("org_unit"):
            raise forms.ValidationError("Select one directory group or one organizational unit.")
        return data
