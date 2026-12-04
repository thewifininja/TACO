from django import forms
from django.contrib.auth.validators import UnicodeUsernameValidator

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
