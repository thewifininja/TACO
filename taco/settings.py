import os
import re
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured


BASE_DIR = Path(__file__).resolve().parent.parent
RECOVERY_STATE_DIR = Path(os.environ.get("TACO_RECOVERY_STATE_DIR", BASE_DIR / "secrets" / "recovery"))
BACKUP_DIR = Path(os.environ.get("TACO_BACKUP_DIR", RECOVERY_STATE_DIR / "backups"))
WORKSPACE_CUSTOMER = os.environ.get("TACO_GOOGLE_CUSTOMER", "")
if WORKSPACE_CUSTOMER and not re.fullmatch(r"C[A-Za-z0-9]{1,23}", WORKSPACE_CUSTOMER):
    raise ImproperlyConfigured("TACO_GOOGLE_CUSTOMER must be the Workspace customer ID beginning with C.")
DIRECTORY_SOURCE = f"google:{WORKSPACE_CUSTOMER}" if WORKSPACE_CUSTOMER else "mock"


def secret(name):
    filename = os.environ.get(f"{name}_FILE")
    if not filename:
        raise ImproperlyConfigured(f"Set {name}_FILE to a mounted secret file.")
    value = Path(filename).read_text(encoding="utf-8").strip()
    if not value:
        raise ImproperlyConfigured(f"{name}_FILE points to an empty file.")
    return value


SECRET_KEY = secret("TACO_SECRET_KEY")
PSK_KEY_FILE = os.environ.get("TACO_PSK_KEY_FILE", BASE_DIR / "secrets" / "psk_key")
FORTIGATE_KEY_FILE = os.environ.get("TACO_FORTIGATE_KEY_FILE", BASE_DIR / "secrets" / "fortigate_key")
DIRECTORY_KEY_FILE = os.environ.get("TACO_DIRECTORY_KEY_FILE", BASE_DIR / "secrets" / "directory_key")
DEBUG = False
ALLOWED_HOSTS = ["localhost", *os.environ.get("TACO_ALLOWED_HOSTS", "127.0.0.1").split(",")]
CSRF_TRUSTED_ORIGINS = os.environ.get("TACO_TRUSTED_ORIGINS", "").split()
TLS_MODE = os.environ.get("TACO_TLS_MODE", "direct")
if TLS_MODE not in {"direct", "proxy"}:
    raise ImproperlyConfigured("Set TACO_TLS_MODE to direct or proxy.")
BIND_IP = os.environ.get("TACO_BIND_IP", "127.0.0.1")
if TLS_MODE == "proxy":
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_SSL_REDIRECT = True
SECURE_REDIRECT_EXEMPT = [r"^healthz/$"]
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SESSION_COOKIE_AGE = 8 * 60 * 60
CSRF_FAILURE_VIEW = "taco.views.csrf_failure"

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "accounts",
    "credentials",
    "directory",
    "infrastructure",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "accounts.access.KeyAccessMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
ROOT_URLCONF = "taco.urls"
WSGI_APPLICATION = "taco.wsgi.application"
TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "templates"],
    "APP_DIRS": True,
    "OPTIONS": {
        "context_processors": [
            "django.template.context_processors.request",
            "django.contrib.auth.context_processors.auth",
            "django.contrib.messages.context_processors.messages",
        ],
    },
}]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("POSTGRES_DB", "taco"),
        "USER": os.environ.get("POSTGRES_USER", "taco"),
        "PASSWORD": secret("POSTGRES_PASSWORD"),
        "HOST": os.environ.get("POSTGRES_HOST", "db"),
        "PORT": os.environ.get("POSTGRES_PORT", "5432"),
        "OPTIONS": {"connect_timeout": 5},
    },
}
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": f"django.contrib.auth.password_validation.{validator}"}
    for validator in (
        "UserAttributeSimilarityValidator",
        "MinimumLengthValidator",
        "CommonPasswordValidator",
        "NumericPasswordValidator",
    )
]
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "dashboard"
LOGOUT_REDIRECT_URL = "login"
USE_TZ = True
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
