import hmac
from secrets import token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.core.mail import EmailMultiAlternatives, get_connection
from django.views.decorators.debug import sensitive_variables

from taco.recovery_keys import restored_keys

from .models import SmtpSettings


class SmtpDeliveryError(Exception):
    pass


PASSWORD_CONTEXT = b"TACO SMTP password v1"
NONCE_SIZE = 12


def password_key():
    key = restored_keys().get("SMTP_KEY")
    return bytes.fromhex(key) if key else hmac.digest(settings.SECRET_KEY.encode(), PASSWORD_CONTEXT, "sha256")


def password_cipher():
    return AESGCM(password_key())


@sensitive_variables("password")
def encrypt_password(password):
    nonce = token_bytes(NONCE_SIZE)
    return nonce + password_cipher().encrypt(nonce, password.encode(), PASSWORD_CONTEXT)


def decrypt_password(config):
    secret = bytes(config.encrypted_password)
    if not secret:
        return ""
    try:
        return password_cipher().decrypt(secret[:NONCE_SIZE], secret[NONCE_SIZE:], PASSWORD_CONTEXT).decode()
    except (InvalidTag, ValueError):
        raise SmtpDeliveryError("The saved SMTP password could not be read. Enter it again in Settings.") from None


@sensitive_variables("connection", "body", "html_body", "message", "recipients")
def send(config, subject, body, recipients, *, html_body=""):
    connection = get_connection(
        "django.core.mail.backends.smtp.EmailBackend", host=config.host, port=config.port,
        username=config.username, password=decrypt_password(config),
        use_tls=config.security == SmtpSettings.Security.STARTTLS,
        use_ssl=config.security == SmtpSettings.Security.TLS, timeout=10,
    )
    # BCC keeps the configured recipients private from each other.
    message = EmailMultiAlternatives(subject, body, config.sender, bcc=recipients, connection=connection)
    if html_body:
        message.attach_alternative(html_body, "text/html")
    try:
        delivered = message.send()
    except (OSError, ValueError):
        raise SmtpDeliveryError("Could not send mail. Check the SMTP connection, credentials, and addresses.") from None
    if delivered != 1:
        raise SmtpDeliveryError("The SMTP server did not accept the message.")
