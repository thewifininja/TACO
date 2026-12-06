import json
from pathlib import Path

from django.conf import settings


def restored_keys():
    directory = settings.RECOVERY_STATE_DIR
    active = directory / "keys.json"
    pending = directory / "keys.pending.json"
    if not active.exists() and pending.exists():
        from accounts.models import BackupSettings

        if BackupSettings.objects.filter(pk=1, recovery_paused=True).exists():
            active = pending
    try:
        return json.loads(active.read_text())
    except FileNotFoundError:
        return {}


def credential_key(setting):
    key = restored_keys().get(setting)
    if key is None:
        key = Path(getattr(settings, setting)).read_text(encoding="ascii").strip()
    value = bytes.fromhex(key)
    if len(value) != 32:
        raise ValueError("Expected a 32-byte encryption key")
    return value
