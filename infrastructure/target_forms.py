import ssl
from ipaddress import IPv6Address

from django import forms

from .fortigate import DiscoveryError, fortigate_origin
from .models import FortiGate


class FortiGateForm(forms.ModelForm):
    origin = forms.CharField(
        label="Management address", max_length=255,
        help_text="Enter a hostname or IP address, with a port if needed.",
    )
    token = forms.RegexField(
        r"^[!-~]+$", max_length=512, label="REST API token",
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}),
        error_messages={"invalid": "Enter a token without spaces or line breaks."},
    )
    ca_pem = forms.CharField(
        label="Private CA certificate (PEM)", required=False, max_length=32768,
        widget=forms.Textarea(attrs={"rows": 4}),
        help_text="Optional. Use this for a FortiGate certificate issued by a private CA.",
    )
    field_order = ["name", "origin", "vdom", "token", "ca_pem", "skip_certificate_validation"]

    class Meta:
        model = FortiGate
        fields = ["name", "origin", "vdom", "ca_pem", "skip_certificate_validation"]
        labels = {"vdom": "VDOM", "skip_certificate_validation": "Skip certificate validation"}
        help_texts = {
            "skip_certificate_validation": "HTTPS remains enabled. TACO skips verifying the FortiGate’s identity.",
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance._state.adding:
            self.fields["vdom"].initial = "root"
        else:
            self.fields["token"].required = False
            self.fields["token"].help_text = "Leave blank to keep the stored token."

    def clean_origin(self):
        value = self.cleaned_data["origin"]
        if "://" not in value and value.count(":") > 1 and not value.startswith("["):
            try:
                value = f"[{IPv6Address(value)}]"
            except ValueError:
                pass
        try:
            return fortigate_origin(value if "://" in value else f"https://{value}")
        except DiscoveryError as error:
            raise forms.ValidationError(str(error)) from None

    def clean_ca_pem(self):
        pem = self.cleaned_data["ca_pem"]
        if pem:
            try:
                if "PRIVATE KEY" in pem:
                    raise ValueError
                ssl.create_default_context(cadata=pem)
            except (ssl.SSLError, TypeError, ValueError):
                raise forms.ValidationError("Enter a valid PEM certificate or bundle.") from None
        return pem

    def clean(self):
        data = super().clean()
        if not self.instance._state.adding and "origin" in self.changed_data and not data.get("token"):
            self.add_error("token", "Enter a token for the new management address.")
        return data


class NewProfileForm(forms.Form):
    name = forms.RegexField(
        r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,34}$", label="New MPSK profile name", max_length=35,
        error_messages={"invalid": "Use up to 35 letters, digits, dots, dashes, or underscores."},
    )
    confirm = forms.BooleanField(label="Create an empty profile on this FortiGate")
