from secrets import token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from taco.recovery_keys import credential_key

from .providers import DirectoryImportError


NONCE_SIZE = 12


def cipher():
    try:
        key = credential_key("DIRECTORY_KEY_FILE")
    except (OSError, ValueError):
        raise DirectoryImportError("The directory encryption key file is missing or invalid.") from None
    return AESGCM(key)


def seal(connection_id, data):
    nonce = token_bytes(NONCE_SIZE)
    return nonce + cipher().encrypt(nonce, data, connection_id.bytes)


def unseal(connection_id, ciphertext):
    try:
        ciphertext = bytes(ciphertext)
        return cipher().decrypt(ciphertext[:NONCE_SIZE], ciphertext[NONCE_SIZE:], connection_id.bytes)
    except (InvalidTag, ValueError):
        raise DirectoryImportError("The directory credential cannot be decrypted. Check the deployment key.") from None
