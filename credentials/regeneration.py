from itertools import batched

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.contrib.auth import get_user_model
from django.db import connection, transaction
from django.db.models import Q
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from accounts.activity import record_activity
from accounts.models import BackupSettings
from directory.models import DirectoryConnection, LocalIdentity, SyncRun
from infrastructure.preview_events import active_policies, queue_profiles

from . import psk, remote_psk, replacement_email
from .forms import PskGenerationSettingsForm
from .models import LocalPsk, PskEvent, PskRegeneration, RemotePsk, RemotePskChange


class RegenerationError(Exception):
    pass


def row(credential, identity, identifier, *, source=""):
    return {
        "key": credential.pk, "revision": credential.revision,
        "name": identity.display_name, "identifier": identifier, "source": source, "email": identity.email,
    }


def local_selection(user_ids, *, lock=False, reviewed=None):
    users = LocalIdentity.objects.filter(pk__in=user_ids).order_by("pk")
    if lock:
        users = users.select_for_update()
    users = list(users)
    keys = {
        key.identity_id: key for key in LocalPsk.objects.filter(identity_id__in=user_ids).order_by("pk")
    }
    if reviewed is not None and (
        len(users) != len(reviewed) or any(
            reviewed[user.pk] != (user.enabled, keys[user.pk].revision if user.pk in keys else 0)
            for user in users
        )
    ):
        raise RegenerationError("A selected user or key changed. Select the users again.")
    targets, skipped, credentials = [], [], []
    for user in users:
        credential = keys.get(user.pk)
        if user.enabled and credential:
            targets.append(row(credential, user, user.username))
            credentials.append(credential)
        else:
            skipped.append({
                "name": user.display_name, "identifier": user.username,
                "reason": "Disabled" if not user.enabled else "No existing key",
            })
    return targets, skipped, credentials


def remote_selection(key_ids, *, lock=False):
    keys = RemotePsk.objects.filter(pk__in=key_ids).order_by("pk")
    connections = DirectoryConnection.objects.filter(pk__in=keys.values("connection_id")).order_by("pk")
    if lock:
        connections = connections.select_for_update()
    sources = {source.pk: source for source in connections}
    credentials, targets, rules = [], [], {}
    for source in sources.values():
        run = remote_psk.latest_run(source)
        if not source.enabled or not run or run.status != SyncRun.Status.SUCCEEDED:
            continue
        source_keys = list(keys.filter(connection=source))
        identities = {
            identity.external_id: identity
            for identity in run.identities.filter(
                suspended=False, external_id__in=[key.external_id for key in source_keys],
            )
        }
        for key in source_keys:
            identity = identities.get(key.external_id)
            if identity:
                credentials.append(key)
                targets.append(row(key, identity, identity.email, source=source.name))
        if identities:
            generator = PskGenerationSettingsForm.from_saved(source.psk_generation_settings)
            rules[source.source] = generator.cleaned_data if generator.is_valid() else None
    return targets, rules, credentials


def create_local_preview(operator, reviewed, rules):
    targets, skipped, _ = local_selection(reviewed, reviewed=reviewed)
    if not targets:
        raise RegenerationError("Select at least one enabled user with an existing Wi-Fi key.")
    return PskRegeneration.objects.create(
        created_by=operator, kind=PskRegeneration.Kind.LOCAL,
        plan={"targets": targets, "skipped": skipped, "rules": rules,
              "users": [user_id for user_id in reviewed]},
    )


def create_remote_preview(operator, keys):
    targets, rules, _ = remote_selection(keys)
    if not targets or len(targets) != len(keys):
        raise RegenerationError("Select current remote users with existing keys. Refresh the list and try again.")
    return PskRegeneration.objects.create(
        created_by=operator, kind=PskRegeneration.Kind.REMOTE,
        plan={"targets": targets, "rules": rules, "skipped": []},
    )


def audit(job, action, *, operator=None, status="succeeded"):
    record_activity(
        operator, action, str(job.pk), detail=f"{len(job.plan['targets'])} {job.kind} Wi-Fi keys",
        administrator_only=True, status=status,
    )


@sensitive_variables()
def replacement(generator, existing):
    for _ in range(2):
        key = generator.generate_key()
        if key != existing:
            return key
    raise RegenerationError("A distinct replacement key could not be generated. Review the generation settings.")


@sensitive_variables()
def apply(job, operator):
    plan = job.plan
    is_local = job.kind == PskRegeneration.Kind.LOCAL
    override = plan.get("generation_override")
    if is_local:
        targets, skipped, credentials = local_selection(plan["users"], lock=True)
        rules = {"local": plan["rules"]}
        if skipped != plan["skipped"]:
            raise RegenerationError("The selected users changed. Create and approve a new preview.")
    else:
        targets, rules, credentials = remote_selection([item["key"] for item in plan["targets"]], lock=True)
        if override is None and rules != plan["rules"]:
            raise RegenerationError("A source or its generation settings changed. Create and approve a new preview.")
    approved_targets = plan["targets"]
    if len(targets) != len(approved_targets) or any(
        any(actual.get(field) != value for field, value in approved.items() if field != "email" or plan.get("email_replacements"))
        for actual, approved in zip(targets, approved_targets)
    ):
        raise RegenerationError("A selected user or key changed. Create and approve a new preview.")

    generation_settings = {"override": override} if override is not None else rules
    if any(data is None for data in generation_settings.values()):
        raise RegenerationError("A source’s generation settings need review. Create and approve a new preview.")
    generators = {
        source: PskGenerationSettingsForm.from_saved(data) for source, data in generation_settings.items()
    }
    if any(not generator.is_valid() for generator in generators.values()):
        raise RegenerationError("The generation settings are invalid. Create and approve a new preview.")
    custom_generator = generators.get("override")

    key = psk.load_key()
    psk.current_key_fingerprint(key)
    cipher = AESGCM(key)
    event_model = PskEvent if is_local else RemotePskChange
    key_model = LocalPsk if is_local else RemotePsk
    profiles = Q()
    remote_ids = {}
    for batch in batched(credentials, 500):
        for credential in batch:
            if is_local:
                generator = custom_generator or generators["local"]
                plaintext = replacement(generator, psk.decrypt_local(credential, cipher=cipher))
                credential.ciphertext = psk.encrypt_local(cipher, credential.identity_id, plaintext)
            else:
                source = credential.connection_id
                generator = custom_generator or generators[source.hex]
                plaintext = replacement(generator, remote_psk.decrypt(credential, cipher=cipher))
                credential.ciphertext = remote_psk.encrypt(cipher, source, credential.external_id, plaintext)
                remote_ids.setdefault(source, []).append(credential.external_id)
            credential.revision += 1
        key_model.objects.bulk_update(batch, ["ciphertext", "revision"])
        event_model.objects.bulk_create([
            event_model(credential=credential, operator=operator, action=PskEvent.Action.RESET)
            for credential in batch
        ])
    if is_local:
        profiles = Q(local_group__identities__in=[key.identity_id for key in credentials])
    else:
        for source, key_ids in remote_ids.items():
            profiles |= Q(remote_group__connection_id=source, remote_group__members__identity__external_id__in=key_ids)
    if plan.get("email_replacements"):
        replacement_email.register(job, credentials)
    queue_profiles(active_policies().filter(profiles))


@transaction.atomic
def process_one():
    if BackupSettings.objects.filter(pk=1, recovery_paused=True).exists():
        return False
    jobs = PskRegeneration.objects.filter(
        status=PskRegeneration.Status.PENDING, run_at__lte=timezone.now(),
    ).order_by("run_at", "pk")
    if connection.features.has_select_for_update_skip_locked:
        jobs = jobs.select_for_update(skip_locked=True)
    else:
        jobs = jobs.select_for_update()
    job = jobs.first()
    if not job:
        return False
    operator = get_user_model().objects.select_for_update().filter(
        pk=job.created_by_id, is_active=True, is_staff=True, is_superuser=True,
    ).first()
    try:
        with transaction.atomic():
            if not operator:
                raise RegenerationError("The approving administrator no longer has access. Create a new preview.")
            apply(job, operator)
    except (RegenerationError, psk.PskError) as error:
        job.status = PskRegeneration.Status.BLOCKED
        job.error = str(error)
        audit(job, "Bulk Wi-Fi key regeneration needs review", operator=operator, status="failed")
    else:
        job.status = PskRegeneration.Status.SUCCEEDED
        audit(job, "Bulk Wi-Fi key regeneration completed", operator=operator)
    job.finished_at = timezone.now()
    job.save(update_fields=["status", "error", "finished_at"])
    return True
