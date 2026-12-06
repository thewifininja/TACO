from django.test import TestCase

from credentials.models import RemotePsk

from .models import DirectoryConnection, RemoteGroupApply, RemoteGroupMember, RemoteUserGroup, SyncRun
from .providers import MockWorkspace
from .retention import process_one
from .sync import process_one as process_sync, queue_sync


class DirectoryRetentionTests(TestCase):
    def test_compaction_keeps_current_snapshots_keys_history_and_applied_identity_references(self):
        connection = DirectoryConnection.objects.create(name="Fixture")
        snapshots = []
        for _ in range(3):
            run, _ = queue_sync(None, connection.source)
            self.assertTrue(process_sync(MockWorkspace(), source=connection.source))
            snapshots.append(run)
        oldest, previous, current = snapshots
        group = RemoteUserGroup.objects.create(connection=connection, name="Test")
        identity = oldest.identities.get(external_id="alex")
        member = RemoteGroupMember.objects.create(group=group, identity=identity)
        applied = RemoteGroupApply.objects.create(group=group, snapshot=oldest, rule_revision=1, added=1, removed=0, kept=0)
        key = RemotePsk.objects.create(connection=connection, external_id="alex", ciphertext=b"fixture")
        self.assertFalse(process_one())
        connection.compact_old_snapshots = True
        connection.save(update_fields=["compact_old_snapshots"])

        self.assertTrue(process_one())
        self.assertTrue(process_one())
        self.assertFalse(process_one())
        oldest.refresh_from_db()
        self.assertIsNotNone(oldest.snapshot_compacted_at)
        self.assertEqual(list(oldest.identities.values_list("pk", flat=True)), [identity.pk])
        self.assertFalse(oldest.groups.exists())
        self.assertTrue(RemoteGroupApply.objects.filter(pk=applied.pk).exists())
        self.assertTrue(RemotePsk.objects.filter(pk=key.pk).exists())
        self.assertEqual(SyncRun.objects.count(), 3)
        self.assertEqual(previous.identities.count(), 5)
        self.assertEqual(current.identities.count(), 5)

        member.delete()
        self.assertTrue(process_one())
        self.assertFalse(oldest.identities.exists())
        self.assertFalse(oldest.org_units.exists())
