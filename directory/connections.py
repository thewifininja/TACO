from django.utils import timezone

from .connection_key import unseal
from .entra import EntraDirectory
from .google_workspace import WorkspaceDirectory
from .models import DirectoryConnection, SyncRun
from .providers import DirectoryImportError, MockWorkspace
from .sync import ACTIVE_STATES


def invalidate_active_syncs(connection):
    SyncRun.objects.filter(source=connection.source, status__in=ACTIVE_STATES).update(
        status=SyncRun.Status.FAILED,
        error="The connection settings changed. Run a new sync when ready.",
        finished_at=timezone.now(),
        claim_id=None,
        leased_until=None,
    )


class ManagedDirectory:
    def __init__(self, pk):
        self.pk = pk

    def fetch_snapshot(self):
        connection = DirectoryConnection.objects.filter(pk=self.pk, enabled=True).first()
        if connection is None:
            raise DirectoryImportError("This directory connection is disabled.")
        if connection.provider == DirectoryConnection.Provider.MOCK:
            return MockWorkspace().fetch_snapshot()
        if connection.provider == DirectoryConnection.Provider.ENTRA:
            return EntraDirectory(
                connection.tenant_id, connection.client_id, unseal(connection.pk, connection.encrypted_key).decode(),
            ).fetch_snapshot()
        if connection.provider != DirectoryConnection.Provider.GOOGLE:
            raise DirectoryImportError("This directory provider is unsupported.")
        key = unseal(connection.pk, connection.encrypted_key)
        return WorkspaceDirectory(connection.customer_id, connection.subject, key_data=key).fetch_snapshot()
