from django import forms


class IntervalForm(forms.Form):
    interval_minutes = forms.TypedChoiceField(
        label="Frequency", required=False, coerce=int, empty_value=None,
        choices=[
            ("", "Off"), (15, "Every 15 minutes"), (60, "Every hour"),
            (360, "Every 6 hours"), (720, "Every 12 hours"),
            (1440, "Daily"), (10080, "Weekly"),
        ],
    )
