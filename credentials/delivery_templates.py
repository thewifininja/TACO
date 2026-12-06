from collections import Counter
from html import escape
from html.parser import HTMLParser
from string import Template
from typing import NamedTuple

from django.core.exceptions import ValidationError
from django.views.decorators.debug import sensitive_variables


DEFAULT_TEXT = "Hi ${name},\n\nYour Wi-Fi passphrase is:\n${key}\n\nEnter it when prompted to join your Wi-Fi network."
DEFAULT_HTML = """<div style="max-width:560px;margin:24px auto;padding:24px;border:1px solid #dedede;border-radius:12px;font-family:Arial,sans-serif;color:#202020;background:#fff">
  <h1 style="margin:0 0 16px;font-size:24px">Your Wi-Fi key</h1>
  <p>Hi ${name},</p>
  <p>Enter this passphrase when prompted to join your Wi-Fi network:</p>
  <p style="padding:16px;background:#fff2e6;border-radius:8px;font-size:18px;font-family:monospace;white-space:pre-wrap;overflow-wrap:anywhere">${key}</p>
</div>"""
DEMO_NAME = "Example User"
DEMO_KEY = "Sample-Fi-48!"
VARIABLES = {"name", "key"}


class Message(NamedTuple):
    subject: str
    text: str
    html: str


def placeholders(text):
    return Counter(
        match["named"] or match["braced"]
        for match in Template.pattern.finditer(text)
        if match["named"] or match["braced"]
    )


class EmailText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.in_style = False
        self.active_content = False
        self.variables = Counter()

    def handle_starttag(self, tag, attrs):
        if tag == "style":
            self.in_style = True
        if tag in {"script", "iframe", "frame", "object", "embed", "form", "meta", "base", "title", "textarea"}:
            self.active_content = True
        if any(name.startswith("on") or name == "srcdoc" for name, _ in attrs):
            self.active_content = True

    def handle_endtag(self, tag):
        if tag == "style":
            self.in_style = False

    def handle_data(self, data):
        if not self.in_style:
            self.variables.update(placeholders(data))


def validate_templates(subject, body, html_body):
    title = Template(subject)
    if not title.is_valid() or title.get_identifiers() or "\n" in subject or "\r" in subject:
        raise ValidationError("Use plain text for the subject. Put placeholders in the message body.")

    for text in (body, html_body):
        if not text:
            continue
        template = Template(text)
        if not template.is_valid() or set(template.get_identifiers()) - VARIABLES:
            raise ValidationError("Use ${name} and ${key} in the message body. Use $$ for a literal dollar sign.")
        if "key" not in template.get_identifiers():
            raise ValidationError("Include ${key} in each message body.")

    if html_body:
        parser = EmailText()
        try:
            parser.feed(html_body)
            parser.close()
        except (AssertionError, ValueError):
            raise ValidationError("Enter valid HTML for the email body.") from None
        if parser.active_content:
            raise ValidationError("Use email markup without scripts, forms, or embedded pages.")
        if placeholders(html_body) != parser.variables:
            raise ValidationError("Put placeholders in visible HTML text, outside tags, links, and styles.")


@sensitive_variables("key")
def render_message(config, name, key):
    return Message(
        Template(config.subject).substitute(),
        Template(config.body).substitute(name=name, key=key),
        Template(config.html_body).substitute(name=escape(name), key=escape(key)) if config.html_body else "",
    )
