import logging
import os
import signal
from threading import Event

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import OperationalError, connections

from directory.connections import ManagedDirectory
from directory.models import DirectoryConnection
from directory.providers import MockWorkspace
from directory.google_workspace import WorkspaceDirectory
from directory.sync import process_one
from directory.sync_schedule import queue_due
from infrastructure.preview_schedule import process_one as process_preview


logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Process directory syncs and scheduled FortiGate previews."

    def handle(self, *args, **options):
        stopping = Event()

        def stop(signum, frame):
            stopping.set()

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        provider = MockWorkspace()
        if settings.WORKSPACE_CUSTOMER:
            provider = WorkspaceDirectory(
                settings.WORKSPACE_CUSTOMER, os.environ.get("TACO_GOOGLE_SUBJECT"),
                os.environ.get("TACO_GOOGLE_KEY_FILE"),
            )
        self.stdout.write("TACO worker ready.")

        while not stopping.is_set():
            try:
                processed = queue_due()
                processed = process_one(provider) or processed
                sources = DirectoryConnection.objects.filter(enabled=True).values_list("pk", flat=True)
                for source in sources:
                    if stopping.is_set():
                        break
                    if process_one(ManagedDirectory(source), source=source.hex):
                        processed = True
                if not stopping.is_set() and process_preview():
                    processed = True
            except OperationalError:
                logger.warning("Database unavailable. Retrying worker jobs.")
                processed = False
            finally:
                connections.close_all()
            if not processed:
                stopping.wait(2)
