from hashlib import sha256
from pathlib import Path
from secrets import SystemRandom, token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from taco.recovery_keys import credential_key
from django.db import transaction
from django.views.decorators.debug import sensitive_variables

from directory.models import LocalIdentity
from infrastructure.preview_events import queue_local_user

from .models import LocalPsk, PskEvent, RemotePsk


NONCE_SIZE = 12
KEEP_SCHEDULE = object()
COMMON_WORDS = tuple(Path(__file__).with_name("common_words.txt").read_text(encoding="ascii").split())


class PskError(Exception):
    pass


def load_key():
    try:
        key = credential_key("PSK_KEY_FILE")
    except (OSError, ValueError):
        raise PskError("The PSK encryption key file is missing or invalid.") from None
    return key


def current_key_fingerprint(key):
    fingerprint = sha256(key).hexdigest()
    if any(model.objects.exclude(key_fingerprint=fingerprint).exists() for model in (LocalPsk, RemotePsk)):
        raise PskError("Restore the original encryption key before saving PSKs.")
    return fingerprint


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


@sensitive_variables("plaintext")
def encrypt_local(cipher, identity_id, plaintext):
    nonce = token_bytes(NONCE_SIZE)
    return nonce + cipher.encrypt(nonce, plaintext.encode("ascii"), binding(identity_id))


@transaction.atomic
@sensitive_variables("plaintext", "key", "ciphertext")
def save(identity_id, operator, plaintext, action, expected_revision, *, email_after_deployment=False):
    identity = lock_enabled_identity(identity_id)
    credential = LocalPsk.objects.filter(identity=identity).first()
    revision = credential.revision if credential else 0
    if revision != expected_revision:
        raise PskError("The current PSK has changed. Reload this page before trying again.")

    key = load_key()
    fingerprint = current_key_fingerprint(key)

    if credential is None:
        credential = LocalPsk(identity=identity, key_fingerprint=fingerprint)
    credential.ciphertext = encrypt_local(AESGCM(key), identity.pk, plaintext)
    credential.revision = revision + 1
    credential.save()
    PskEvent.objects.create(credential=credential, operator=operator, action=action)
    if email_after_deployment:
        from .replacement_email import register_single

        register_single(credential, identity.email, operator)
    queue_local_user(identity_id)


@transaction.atomic
def reveal(identity_id, operator):
    identity = lock_enabled_identity(identity_id)
    credential = LocalPsk.objects.filter(identity=identity).first()
    if credential is None:
        raise PskError("Set a PSK for this user first.")
    plaintext = decrypt_local(credential)
    PskEvent.objects.create(
        credential=credential, operator=operator, action=PskEvent.Action.REVEALED
    )
    return plaintext


@sensitive_variables("plaintext", "ciphertext")
def decrypt_local(credential, *, cipher=None):

    nonce, ciphertext = credential.ciphertext[:NONCE_SIZE], credential.ciphertext[NONCE_SIZE:]
    try:
        plaintext = (cipher if cipher is not None else AESGCM(load_key())).decrypt(
            bytes(nonce), bytes(ciphertext), binding(credential.identity_id),
        )
    except (InvalidTag, ValueError):
        raise PskError("This PSK could not be decrypted. Check the deployment encryption key.") from None
    return plaintext.decode("ascii")


@transaction.atomic
def save_constraints(identity_id, operator, *, mode, maximum, expected_revision, schedule=KEEP_SCHEDULE):
    LocalIdentity.objects.select_for_update().get(pk=identity_id)
    credential = LocalPsk.objects.defer("ciphertext").filter(identity_id=identity_id).first()
    if credential is None:
        raise PskError("Set a PSK for this user first.")
    if credential.constraints_revision != expected_revision:
        raise PskError("The key constraints have changed. Reload this page before trying again.")
    if schedule is KEEP_SCHEDULE:
        schedule = credential.psk_schedule
    if (mode, maximum, schedule) == (credential.client_limit_mode, credential.max_key_clients, credential.psk_schedule):
        return
    credential.client_limit_mode = mode
    credential.max_key_clients = maximum
    credential.psk_schedule = schedule
    credential.constraints_revision += 1
    credential.save(update_fields=["client_limit_mode", "max_key_clients", "constraints_revision", "psk_schedule"])
    PskEvent.objects.create(credential=credential, operator=operator, action=PskEvent.Action.CONSTRAINT)
    queue_local_user(identity_id)
