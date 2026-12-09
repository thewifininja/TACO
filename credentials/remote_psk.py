from secrets import token_bytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.db import transaction
from django.views.decorators.debug import sensitive_variables

from directory.models import DirectoryConnection, SyncRun
from directory.sync import latest_success
from infrastructure.preview_events import queue_remote_keys

from .forms import PskGenerationSettingsForm
from .models import PskEvent, RemotePsk, RemotePskChange, RemotePskReveal
from .psk import KEEP_SCHEDULE, NONCE_SIZE, PskError, current_key_fingerprint, load_key


def latest_run(connection):
    return SyncRun.objects.filter(source=connection.source).order_by("-pk").first()


def binding(connection_id, external_id):
    return f"taco/remote-wpa2-psk/v1/{connection_id}/{external_id}".encode("utf-8")


def active_identity(connection, external_id):
    run = latest_run(connection)
    if connection.enabled and run is not None and run.status == SyncRun.Status.SUCCEEDED:
        return run.identities.managed().filter(external_id=external_id, suspended=False).first()
    return None


@sensitive_variables("plaintext")
def encrypt(cipher, connection_id, external_id, plaintext):
    nonce = token_bytes(NONCE_SIZE)
    return nonce + cipher.encrypt(nonce, plaintext.encode("ascii"), binding(connection_id, external_id))


@transaction.atomic
@sensitive_variables("plaintext", "key")
def save(connection_id, external_id, operator, plaintext, action, expected_revision, *, email_after_deployment=False):
    connection = DirectoryConnection.objects.select_for_update().get(pk=connection_id)
    identity = active_identity(connection, external_id)
    if identity is None:
        raise PskError("Editing requires an active user in a current successful sync.")
    credential = RemotePsk.objects.filter(connection=connection, external_id=external_id).first()
    revision = credential.revision if credential else 0
    if revision != expected_revision:
        raise PskError("The current PSK has changed. Reload this page before trying again.")
    key = load_key()
    fingerprint = current_key_fingerprint(key)
    if credential is None:
        credential = RemotePsk(
            connection=connection, external_id=external_id, issued_by=operator, key_fingerprint=fingerprint,
        )
    credential.ciphertext = encrypt(AESGCM(key), connection.pk, external_id, plaintext)
    credential.revision = revision + 1
    credential.save()
    RemotePskChange.objects.create(credential=credential, operator=operator, action=action)
    if email_after_deployment:
        from .replacement_email import register_single

        register_single(credential, identity.email, operator, remote=True)
    queue_remote_keys(connection_id, [external_id])


@transaction.atomic
def save_constraints(connection_id, external_id, operator, *, mode, maximum, expected_revision, schedule=KEEP_SCHEDULE):
    connection = DirectoryConnection.objects.select_for_update().get(pk=connection_id)
    if active_identity(connection, external_id) is None:
        raise PskError("Editing requires an active user in a current successful sync.")
    credential = RemotePsk.objects.defer("ciphertext").filter(connection=connection, external_id=external_id).first()
    if credential is None:
        raise PskError("Set a PSK for this user first.")
    if credential.constraints_revision != expected_revision:
        raise PskError("The key constraints have changed. Reload this page before trying again.")
    if schedule is KEEP_SCHEDULE:
        schedule = credential.psk_schedule
    if (mode, maximum, schedule) != (credential.client_limit_mode, credential.max_key_clients, credential.psk_schedule):
        credential.client_limit_mode = mode
        credential.max_key_clients = maximum
        credential.psk_schedule = schedule
        credential.constraints_revision += 1
        credential.save(update_fields=["client_limit_mode", "max_key_clients", "constraints_revision", "psk_schedule"])
        RemotePskChange.objects.create(credential=credential, operator=operator, action=PskEvent.Action.CONSTRAINT)
        queue_remote_keys(connection_id, [external_id])


@transaction.atomic
@sensitive_variables("encryption_key", "cipher")
def issue_missing(connections, operator, *, queue=True):
    connections = list(connections.select_for_update().order_by("pk"))
    issued = skipped = 0
    cipher = None
    for connection in connections:
        run = latest_run(connection)
        if not connection.enabled or run is None or run.status != SyncRun.Status.SUCCEEDED:
            skipped += 1
            continue
        existing = RemotePsk.objects.filter(connection=connection)
        missing = run.identities.managed().filter(suspended=False).exclude(external_id__in=existing.values("external_id"))
        if not missing.exists():
            continue
        if cipher is None:
            encryption_key = load_key()
            fingerprint = current_key_fingerprint(encryption_key)
            cipher = AESGCM(encryption_key)

        generator = PskGenerationSettingsForm.from_saved(connection.psk_generation_settings)
        if not generator.is_valid():
            raise PskError(f"Review the PSK generation settings for {connection.name} before generating keys.")
        batch = []
        last_existing = existing.order_by("-pk").values_list("pk", flat=True).first() or 0
        for external_id in missing.values_list("external_id", flat=True).iterator(chunk_size=500):
            ciphertext = encrypt(cipher, connection.pk, external_id, generator.generate_key())
            batch.append(RemotePsk(
                connection=connection, external_id=external_id, ciphertext=ciphertext,
                key_fingerprint=fingerprint, issued_by=operator,
            ))
            if len(batch) == 500:
                RemotePsk.objects.bulk_create(batch)
                issued += len(batch)
                batch.clear()
        RemotePsk.objects.bulk_create(batch)
        issued += len(batch)
        if queue:
            queue_remote_keys(connection.pk, existing.filter(pk__gt=last_existing).values("external_id"))
    return issued, skipped


@transaction.atomic
@sensitive_variables("plaintext")
def reveal(pk, operator):
    credential = RemotePsk.objects.get(pk=pk)
    connection = DirectoryConnection.objects.select_for_update().get(pk=credential.connection_id)
    snapshot = latest_success(connection.source) if connection.enabled else None
    if snapshot is None or not snapshot.identities.managed().filter(
        external_id=credential.external_id, suspended=False,
    ).exists():
        raise PskError("Reveal requires an enabled source and an active user in its last successful sync.")
    plaintext = decrypt(credential)
    RemotePskReveal.objects.create(credential=credential, operator=operator)
    return plaintext


@sensitive_variables("data", "plaintext")
def decrypt(credential, *, cipher=None):
    data = bytes(credential.ciphertext)
    try:
        plaintext = (cipher if cipher is not None else AESGCM(load_key())).decrypt(
            data[:NONCE_SIZE], data[NONCE_SIZE:], binding(credential.connection_id, credential.external_id),
        )
    except (InvalidTag, ValueError):
        raise PskError("This PSK could not be decrypted. Check the deployment encryption key.") from None
    return plaintext.decode("ascii")
