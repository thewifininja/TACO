from hashlib import sha256
from pathlib import Path
from secrets import SystemRandom, token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.db import transaction

from directory.models import LocalIdentity

from .models import LocalPsk, PskEvent


NONCE_SIZE = 12
COMMON_WORDS = tuple(Path(__file__).with_name("common_words.txt").read_text(encoding="ascii").split())


class PskError(Exception):
    pass


def load_key():
    try:
        key = bytes.fromhex(Path(settings.PSK_KEY_FILE).read_text(encoding="ascii").strip())
        if len(key) != 32:
            raise ValueError("Expected a 32-byte key")
    except (OSError, ValueError):
        raise PskError("The PSK encryption key file is missing or invalid.") from None
    return key


def binding(identity_id):
    return f"taco/local-wpa2-psk/v1/{identity_id}".encode("ascii")


def lock_enabled_identity(identity_id):
    identity = LocalIdentity.objects.select_for_update().get(pk=identity_id)
    if not identity.enabled:
        raise PskError("Enable this local user before generating or revealing a PSK.")
    return identity


def generate(minimum, maximum, character_sets):
    random = SystemRandom()
    characters = [random.choice(group) for group in character_sets]
    alphabet = "".join(character_sets)
    length = random.randint(minimum, maximum)
    characters.extend(random.choice(alphabet) for _ in range(length - len(characters)))
    random.shuffle(characters)
    return "".join(characters)


def generate_words(count, separator):
    random = SystemRandom()
    return separator.join(random.choice(COMMON_WORDS) for _ in range(count))


@transaction.atomic
def save(identity_id, operator, plaintext, action, expected_revision):
    identity = lock_enabled_identity(identity_id)
    credential = LocalPsk.objects.filter(identity=identity).first()
    revision = credential.revision if credential else 0
    if revision != expected_revision:
        raise PskError("The current PSK has changed. Reload this page before trying again.")

    key = load_key()
    fingerprint = sha256(key).hexdigest()
    if LocalPsk.objects.exclude(key_fingerprint=fingerprint).exists():
        raise PskError("Restore the original encryption key before saving PSKs.")

    nonce = token_bytes(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("ascii"), binding(identity.pk))
    if credential is None:
        credential = LocalPsk(identity=identity, key_fingerprint=fingerprint)
    credential.ciphertext = nonce + ciphertext
    credential.revision = revision + 1
    credential.save()
    PskEvent.objects.create(credential=credential, operator=operator, action=action)


@transaction.atomic
def reveal(identity_id, operator):
    identity = lock_enabled_identity(identity_id)
    credential = LocalPsk.objects.filter(identity=identity).first()
    if credential is None:
        raise PskError("Set a PSK for this user first.")

    nonce, ciphertext = credential.ciphertext[:NONCE_SIZE], credential.ciphertext[NONCE_SIZE:]
    try:
        plaintext = AESGCM(load_key()).decrypt(bytes(nonce), bytes(ciphertext), binding(identity.pk))
    except (InvalidTag, ValueError):
        raise PskError("This PSK could not be decrypted. Check the deployment encryption key.") from None
    PskEvent.objects.create(
        credential=credential, operator=operator, action=PskEvent.Action.REVEALED
    )
    return plaintext.decode("ascii")
