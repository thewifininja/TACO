import logging
import os
import signal
from threading import Event

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import OperationalError, connections
from accounts.backups import process_one as process_backup
from accounts.models import BackupSettings
from credentials.delivery import process_one as process_key_email
from credentials.regeneration import process_one as process_regeneration

from directory.connections import ManagedDirectory
from directory.models import DirectoryConnection
from directory.providers import MockWorkspace
from directory.google_workspace import WorkspaceDirectory
from directory.retention import process_one as compact_snapshot
from directory.sync import process_one
from directory.sync_schedule import queue_due
from infrastructure.preview_schedule import process_one as process_preview
from infrastructure.automatic import process_one as process_automatic_apply
from infrastructure.removal_alerts import process_one as process_removal_email
from infrastructure.retirement import process_one as process_retirement


logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Process directory syncs, scheduled FortiGate previews, automatic applies, and removal approval email."

    def add_arguments(self, parser):
        parser.add_argument("--role", choices=["all", "directory", "fortigate", "mail"], default="all")

    def handle(self, *args, **options):
        stopping = Event()
        role = options["role"]

        def stop(signum, frame):
            stopping.set()

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        provider = MockWorkspace()
        if role in {"all", "directory"} and settings.WORKSPACE_CUSTOMER:
            provider = WorkspaceDirectory(
                settings.WORKSPACE_CUSTOMER, os.environ.get("TACO_GOOGLE_SUBJECT"),
                os.environ.get("TACO_GOOGLE_KEY_FILE"),
            )
        self.stdout.write("TACO worker ready.")

        while not stopping.is_set():
            try:
                processed = False
                recovery_paused = BackupSettings.objects.filter(pk=1, recovery_paused=True).exists()
                if role in {"all", "directory"}:
                    processed = process_backup()
                if recovery_paused:
                    stopping.wait(2)
                    continue
                if role in {"all", "directory"}:
                    processed = queue_due() or processed
                    processed = process_one(provider) or processed
                    sources = DirectoryConnection.objects.filter(enabled=True).values_list("pk", flat=True)
                    for source in sources:
                        if stopping.is_set():
                            break
                        if process_one(ManagedDirectory(source), source=source.hex):
                            processed = True
                    if not stopping.is_set() and process_regeneration():
                        processed = True
                    if not stopping.is_set() and compact_snapshot():
                        processed = True
                if role in {"all", "fortigate"}:
                    for work in (process_retirement, process_preview, process_automatic_apply):
                        if not stopping.is_set() and work():
                            processed = True
                if role in {"all", "mail"}:
                    for work in (process_removal_email, process_key_email):
                        if not stopping.is_set() and work():
                            processed = True
            except OperationalError:
                logger.warning("Database unavailable. Retrying worker jobs.")
                processed = False
            finally:
                connections.close_all()
            if not processed:
                stopping.wait(2)
