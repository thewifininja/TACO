import json
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryFile
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile

from django.apps import apps
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import DatabaseError, connection, transaction
from django.db.migrations.recorder import MigrationRecorder
from django.views.decorators.debug import sensitive_variables
from psycopg import sql

from credentials.models import PskRegeneration, PskReplacementEmail
from taco.recovery_keys import credential_key

from .activity import record_activity
from .backup_file import BackupError, decrypt, encrypt
from .models import AdministratorSetup, BackupDestination, BackupJob, BackupSettings
from .smtp import password_key


KEY_FIELDS = ("PSK_KEY_FILE", "DIRECTORY_KEY_FILE", "FORTIGATE_KEY_FILE")
HOST_TABLES = {
    BackupDestination._meta.db_table, BackupJob._meta.db_table, BackupSettings._meta.db_table,
    PskRegeneration._meta.db_table, PskReplacementEmail._meta.db_table, "django_session",
}
HOST_MIGRATIONS = {
    ("accounts", "0008_backup_destinations"), ("credentials", "0011_psk_regeneration"),
    ("credentials", "0012_psk_replacement_email"),
}
BOOTSTRAP_TABLES = {"accounts_administratorsetup", "django_content_type", "auth_permission"}


def portable_tables():
    return {
        model._meta.db_table: [field.column for field in model._meta.local_concrete_fields]
        for model in sorted(apps.get_models(include_auto_created=True), key=lambda model: model._meta.db_table)
        if model._meta.managed and not model._meta.proxy and model._meta.db_table not in HOST_TABLES
    }


def manifest(tables):
    return {
        "tables": tables,
        "migrations": [
            list(migration) for migration in sorted(MigrationRecorder(connection).applied_migrations().keys() - HOST_MIGRATIONS)
        ],
    }


def copy_command(table, columns, to):
    return sql.SQL("COPY {} ({}) {}").format(
        sql.Identifier(table), sql.SQL(", ").join(map(sql.Identifier, columns)),
        sql.SQL("TO STDOUT" if to else "FROM STDIN"),
    )


def require_postgres():
    if connection.vendor != "postgresql":
        raise BackupError("Portable backups require PostgreSQL.")


@sensitive_variables()
def create_backup(destination, passphrase):
    require_postgres()
    keys = {setting: credential_key(setting).hex() for setting in KEY_FIELDS}
    keys["SMTP_KEY"] = password_key().hex()
    tables = portable_tables()
    with TemporaryFile(mode="w+b") as plain:
        with transaction.atomic(durable=True), connection.cursor() as cursor:
            cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            with ZipFile(plain, "w", compression=ZIP_DEFLATED, compresslevel=3) as archive:
                archive.writestr("schema.json", json.dumps(manifest(tables)))
                archive.writestr("keys.json", json.dumps(keys))
                for table, columns in tables.items():
                    with (
                        archive.open(f"tables/{table}", "w", force_zip64=True) as target,
                        cursor.cursor.copy(copy_command(table, columns, to=True)) as exported,
                    ):
                        for block in exported:
                            target.write(block)
        plain.seek(0)
        encrypt(plain, destination, passphrase)


def verify_fresh(cursor, tables):
    if not AdministratorSetup.objects.filter(pk=1, completed=False).exists():
        raise BackupError("Restore into a fresh TACO installation before creating an administrator.")
    for table in tables.keys() - BOOTSTRAP_TABLES:
        cursor.execute(sql.SQL("SELECT EXISTS (SELECT 1 FROM {})").format(sql.Identifier(table)))
        if cursor.fetchone()[0]:
            raise BackupError("Restore into a fresh installation with no existing TACO data.")


def import_tables(cursor, archive, tables):
    cursor.execute(sql.SQL("TRUNCATE TABLE {} RESTART IDENTITY").format(
        sql.SQL(", ").join(map(sql.Identifier, (*tables, *sorted(HOST_TABLES)))),
    ))
    cursor.execute("SET CONSTRAINTS ALL DEFERRED")
    for table, columns in tables.items():
        with (
            archive.open(f"tables/{table}") as source,
            cursor.cursor.copy(copy_command(table, columns, to=False)) as imported,
        ):
            while block := source.read(1024 * 1024):
                imported.write(block)
    cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
    for sequence in connection.introspection.sequence_list():
        table, column = sequence["table"], sequence["column"]
        if table in tables:
            cursor.execute(
                sql.SQL("SELECT setval(pg_get_serial_sequence(%s, %s), COALESCE(MAX({0}), 1), "
                        "MAX({0}) IS NOT NULL) FROM {1}").format(sql.Identifier(column), sql.Identifier(table)),
                [table, column],
            )


@sensitive_variables()
def restore_archive(archive, tables):
    expected = {"schema.json", "keys.json", *(f"tables/{table}" for table in tables)}
    if len(archive.namelist()) != len(expected) or set(archive.namelist()) != expected:
        raise BackupError("This backup has a different TACO schema. Restore using the same version as the source.")
    if json.loads(archive.read("schema.json")) != manifest(tables):
        raise BackupError("This backup has a different TACO schema. Restore using the same version as the source.")
    keys = json.loads(archive.read("keys.json"))
    if set(keys) != {*KEY_FIELDS, "SMTP_KEY"} or any(len(bytes.fromhex(key)) != 32 for key in keys.values()):
        raise BackupError("The backup does not contain all required encryption keys.")

    directory = settings.RECOVERY_STATE_DIR
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    pending = directory / "keys.pending.json"
    active = directory / "keys.json"
    with transaction.atomic(durable=True), connection.cursor() as cursor:
        cursor.execute("LOCK TABLE accounts_administratorsetup IN ACCESS EXCLUSIVE MODE")
        verify_fresh(cursor, tables)
        if active.exists():
            raise BackupError("Restore requires a fresh recovery state directory.")
        import_tables(cursor, archive, tables)
        if not get_user_model().objects.filter(is_active=True, is_staff=True, is_superuser=True).exists():
            raise BackupError("The backup has no active system administrator.")
        AdministratorSetup.objects.update_or_create(pk=1, defaults={"completed": True})
        BackupSettings.objects.update_or_create(pk=1, defaults={"recovery_paused": True})
        record_activity(None, "Backup restored", "TACO", administrator_only=True)
        with NamedTemporaryFile(mode="w", dir=directory, delete=False) as staged:
            json.dump(keys, staged)
        Path(staged.name).replace(pending)
        transaction.on_commit(lambda: pending.replace(active), robust=True)


@sensitive_variables()
def restore_backup(source, passphrase):
    require_postgres()
    try:
        with TemporaryFile(mode="w+b") as plain:
            decrypt(source, plain, passphrase)
            with ZipFile(plain) as archive:
                restore_archive(archive, portable_tables())
    except (BadZipFile, ValueError, TypeError, AttributeError, KeyError, DatabaseError, OSError):
        raise BackupError("The backup could not be restored. Check the target version and recovery storage.") from None
