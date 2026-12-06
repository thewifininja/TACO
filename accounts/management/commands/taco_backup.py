import getpass
from pathlib import Path
from tempfile import NamedTemporaryFile

from django.core.management.base import BaseCommand, CommandError
from django.views.decorators.debug import sensitive_variables

from accounts.backup_data import create_backup, restore_backup
from accounts.backup_file import BackupError


class Command(BaseCommand):
    help = "Export an encrypted TACO backup or restore it into a fresh installation."

    def add_arguments(self, parser):
        parser.add_argument("action", choices=["export", "restore"])
        parser.add_argument("archive", type=Path)
        parser.add_argument("--passphrase-file", type=Path)

    @sensitive_variables()
    def handle(self, *args, **options):
        action, archive, passphrase_file = (options[field] for field in ("action", "archive", "passphrase_file"))
        try:
            passphrase = passphrase_file.read_text().rstrip("\r\n") if passphrase_file else getpass.getpass("Backup passphrase: ")
            if not 1 <= len(passphrase) <= 256 or (action == "export" and len(passphrase) < 12):
                raise BackupError("Use a backup passphrase between 12 and 256 characters for new backups.")
            if action == "restore":
                with archive.open("rb") as opened:
                    restore_backup(opened, passphrase)
                self.stdout.write(self.style.SUCCESS("Backup restored. Background work is paused."))
            else:
                with NamedTemporaryFile(mode="w+b", dir=archive.parent, delete=False) as staged:
                    temporary = Path(staged.name)
                    try:
                        create_backup(staged, passphrase)
                        staged.flush()
                        archive.hardlink_to(temporary)
                    finally:
                        temporary.unlink(missing_ok=True)
                self.stdout.write(self.style.SUCCESS("Encrypted backup created."))
        except BackupError as error:
            raise CommandError(str(error)) from None
        except OSError:
            raise CommandError("Could not open the passphrase file or backup archive. Check permissions and the destination.") from None
