from pathlib import Path
from secrets import token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings

from .fortigate import DiscoveryError


NONCE_SIZE = 12


def cipher():
    try:
        key = bytes.fromhex(Path(settings.FORTIGATE_KEY_FILE).read_text(encoding="ascii").strip())
        if len(key) != 32:
            raise ValueError
    except (OSError, ValueError):
        raise DiscoveryError("The FortiGate token encryption key is missing or invalid.") from None
    return AESGCM(key)


def encrypt_token(target, token):
    nonce = token_bytes(NONCE_SIZE)
    return nonce + cipher().encrypt(nonce, token.encode("ascii"), target.id.bytes)


def decrypt_token(target):
    encrypted = bytes(target.encrypted_token)
    try:
        return cipher().decrypt(
            encrypted[:NONCE_SIZE], encrypted[NONCE_SIZE:], target.id.bytes
        ).decode("ascii")
    except (InvalidTag, ValueError):
        raise DiscoveryError("The saved API token could not be decrypted.") from None
