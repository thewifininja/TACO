from django import forms

from .google_workspace import workspace_credentials
from .models import DirectoryConnection
from .providers import DirectoryImportError


class GoogleConnectionForm(forms.ModelForm):
    customer_id = forms.RegexField(
        r"^C[A-Za-z0-9]{1,23}$",
        label="Workspace customer ID",
        error_messages={"invalid": "Enter the Workspace customer ID beginning with C."},
    )
    service_account_key = forms.FileField(
        label="Service account JSON key",
        widget=forms.ClearableFileInput(attrs={"accept": ".json,application/json"}),
    )

    class Meta:
        model = DirectoryConnection
        fields = ["name", "customer_id", "subject", "enabled"]
        labels = {"name": "Connection name", "subject": "Delegated administrator email"}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not self.instance._state.adding:
            self.fields["customer_id"].disabled = True
            self.fields["service_account_key"].required = False
        self.order_fields(["name", "customer_id", "subject", "service_account_key", "enabled"])

    def clean_service_account_key(self):
        upload = self.cleaned_data["service_account_key"]
        if not upload:
            return None
        if upload.size > 65536:
            raise forms.ValidationError("Upload a service account JSON key smaller than 64 KiB.")
        data = upload.read()
        try:
            workspace_credentials(data, self.cleaned_data.get("subject"))
        except DirectoryImportError as error:
            raise forms.ValidationError(str(error)) from None
        return data


class SampleConnectionForm(forms.ModelForm):
    class Meta:
        model = DirectoryConnection
        fields = ["name", "enabled"]
        labels = {"name": "Connection name"}


class EntraConnectionForm(forms.ModelForm):
    tenant_id = forms.UUIDField(label="Directory (tenant) ID")
    client_id = forms.UUIDField(label="Application (client) ID")
    client_secret = forms.CharField(
        label="Client secret value", max_length=1024, widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
    )

    class Meta:
        model = DirectoryConnection
        fields = ["name", "tenant_id", "client_id", "enabled"]
        labels = {"name": "Connection name"}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not self.instance._state.adding:
            self.fields["tenant_id"].disabled = True
            self.fields["client_secret"].required = False
        self.order_fields(["name", "tenant_id", "client_id", "client_secret", "enabled"])
