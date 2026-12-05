from django import forms


class OperatorListFilter(forms.Form):
    search = forms.CharField(
        required=False, max_length=254, label="Search",
        widget=forms.SearchInput,
    )

    def __init__(self, data, *, placeholder, columns, search_name="search"):
        super().__init__(data)
        search = self.fields.pop("search")
        search.widget.attrs.update({"placeholder": placeholder, "aria-label": placeholder})
        self.fields[search_name] = search
        for name, label, choices in columns:
            attrs = {"form": "operator-list-filters"}
            if choices is None:
                widget = forms.TextInput(attrs={**attrs, "aria-label": label})
                field = forms.CharField(required=False, label=label, max_length=254, widget=widget)
            else:
                field = forms.ChoiceField(
                    required=False, label=label, choices=choices, widget=forms.RadioSelect(attrs=attrs),
                )
            self.fields[name] = field

    def table_context(self):
        self.is_valid()
        return {"filters": self, "has_filters": any(self.cleaned_data.values())}
