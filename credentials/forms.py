import re
import string

from django import forms

from . import psk
from .models import MAX_KEY_CLIENTS, KeyClientLimit


CHARACTER_SETS = {
    "lower": ("Lowercase (a–z)", string.ascii_lowercase),
    "upper": ("Uppercase (A–Z)", string.ascii_uppercase),
    "digits": ("Digits (0–9)", string.digits),
    "symbols": ("Symbols (punctuation)", string.punctuation),
}
SEPARATORS = {
    "dash": ("Dash (-)", "-"),
    "dot": ("Dot (.)", "."),
    "underscore": ("Underscore (_)", "_"),
    "space": ("Space", " "),
}


class PskForm(forms.Form):
    revision = forms.IntegerField(min_value=0, widget=forms.HiddenInput)
    confirm_replace = forms.BooleanField(required=False, label="Replace the current key")

    def __init__(self, credential, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["revision"].initial = credential.revision if credential else 0
        if credential:
            self.fields["confirm_replace"].required = True
        else:
            del self.fields["confirm_replace"]


class PskGenerationSettingsForm(forms.Form):
    use_required_attribute = False
    generation_style = forms.ChoiceField(
        choices=[("characters", "Characters"), ("words", "Common words")],
        initial="characters",
        widget=forms.RadioSelect,
    )
    minimum = forms.IntegerField(label="Minimum length", min_value=8, max_value=63, initial=32)
    maximum = forms.IntegerField(label="Maximum length", min_value=8, max_value=63, initial=32)
    character_sets = forms.MultipleChoiceField(
        label="Require at least one from each selected set",
        choices=[(key, label) for key, (label, _) in CHARACTER_SETS.items()],
        initial=["lower", "upper", "digits"],
        widget=forms.CheckboxSelectMultiple,
    )
    word_count = forms.IntegerField(label="Number of words", min_value=3, max_value=8, initial=7)
    separator = forms.ChoiceField(
        label="Word separator",
        choices=[(name, label) for name, (label, _) in SEPARATORS.items()],
        initial="dash",
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.is_bound:
            # Ignore inputs from the inactive style, including stale values
            # from a previous selection in a tab that is still open.
            self.data = self.data.copy()
            style_field = self.add_prefix("generation_style")
            style = self.data.get(style_field, "characters")
            self.data[style_field] = style
            inactive = ("minimum", "maximum", "character_sets") if style == "words" else ("word_count", "separator")
            for name in inactive:
                key = self.add_prefix(name)
                default = self.fields[name].initial
                if isinstance(default, list) and hasattr(self.data, "setlist"):
                    self.data.setlist(key, default)
                else:
                    self.data[key] = default

    @classmethod
    def from_saved(cls, settings):
        defaults = {name: field.initial for name, field in cls.base_fields.items()}
        return cls({**defaults, **settings})

    def clean(self):
        data = super().clean()
        minimum, maximum = data.get("minimum"), data.get("maximum")
        if minimum is not None and maximum is not None and maximum < minimum:
            self.add_error("maximum", "Maximum length must be at least the minimum length.")
        return data

    def generate_key(self):
        if self.cleaned_data["generation_style"] == "words":
            separator = SEPARATORS[self.cleaned_data["separator"]][1]
            return psk.generate_words(self.cleaned_data["word_count"], separator)
        groups = [CHARACTER_SETS[name][1] for name in self.cleaned_data["character_sets"]]
        return psk.generate(self.cleaned_data["minimum"], self.cleaned_data["maximum"], groups)


class KeyEditForm(PskForm):
    email_after_deployment = forms.BooleanField(required=False, label="Email this key after deployment")


class GeneratePskForm(KeyEditForm, PskGenerationSettingsForm):
    field_order = [
        "revision", "generation_style", "minimum", "maximum", "character_sets",
        "word_count", "separator", "confirm_replace",
    ]


class ManualKeySettingsForm(forms.Form):
    key = forms.CharField(
        label="Wi-Fi key",
        max_length=64,
        strip=False,
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password", "spellcheck": "false"}),
    )

    def clean_key(self):
        key = self.cleaned_data["key"]
        if not re.fullmatch(r"[ -~]{8,63}|[0-9a-fA-F]{64}", key):
            raise forms.ValidationError("Enter 8–63 printable ASCII characters or exactly 64 hexadecimal digits.")
        return key


class ManualPskForm(KeyEditForm, ManualKeySettingsForm):
    field_order = ["revision", "key", "confirm_replace"]


class KeyConstraintsForm(forms.Form):
    revision = forms.IntegerField(min_value=0, widget=forms.HiddenInput)
    client_limit_mode = forms.ChoiceField(
        label="Concurrent clients per key", choices=[("inherit", "Inherit deployment policy"), *KeyClientLimit.choices],
    )
    max_key_clients = forms.IntegerField(
        label="Maximum concurrent clients", min_value=1, max_value=MAX_KEY_CLIENTS, required=False,
    )

    schedule = forms.ChoiceField(label="Wi-Fi access schedule", required=False)

    def __init__(self, credential, *args, **kwargs):
        from infrastructure.key_schedules import override_choices

        self.saved_schedule = credential.psk_schedule
        super().__init__(*args, initial={
            "schedule": "inherit" if credential.psk_schedule is None else (
                f"schedule:{credential.psk_schedule}" if credential.psk_schedule else "always"
            ),
            "revision": credential.constraints_revision,
            "client_limit_mode": credential.client_limit_mode or "inherit",
            "max_key_clients": credential.max_key_clients,
        }, **kwargs)
        self.fields["schedule"].choices = [
            ("inherit", "Inherit deployment policy"), ("always", "Always"),
            *((f"schedule:{name}", label) for name, label in override_choices(credential.psk_schedule)),
        ]

    def clean_schedule(self):
        choice = self.cleaned_data["schedule"]
        if not choice:
            return self.saved_schedule
        if choice == "inherit":
            return None
        if choice == "always":
            return ""
        return choice.removeprefix("schedule:")

    def clean(self):
        data = super().clean()
        mode = data.get("client_limit_mode")
        if mode == KeyClientLimit.SPECIFIED and "max_key_clients" in data and data["max_key_clients"] is None:
            self.add_error("max_key_clients", "Enter the maximum number of clients for this key.")
        elif mode != KeyClientLimit.SPECIFIED:
            data["max_key_clients"] = None
        return data
