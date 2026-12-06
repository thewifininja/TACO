import os
from contextlib import nullcontext
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest import skipUnless
from unittest.mock import patch

from django.db import connection
from django.test import TestCase, override_settings
from django.utils import timezone

from credentials.models import RemotePsk
from directory.models import DirectoryConnection, RemoteGroupRule, RemoteUserGroup, SyncRun
from directory.providers import DirectorySnapshot, GroupRecord, OrgUnitRecord, UserRecord
from directory.sync import process_one, queue_sync

from . import automatic, preview_schedule
from .models import DeploymentPolicy, FortiGate, FortiGateKeyPlacement
from .ownership import scope


class SyntheticDirectory:
    def __init__(self, source, size, *, changed=False):
        self.source = source
        self.size = size
        self.changed = changed

    def fetch_snapshot(self):
        groups = tuple(GroupRecord(f"group-{slot}", f"group-{slot}@example.test") for slot in range(5))
        start = 25 if self.changed else 0
        indexes = range(start, start + self.size)
        return DirectorySnapshot(
            (OrgUnitRecord("root", "/"),), groups,
            tuple(
                UserRecord(str(index), f"u{index}@source-{self.source}.example.test", f"Dummy {index}", "root")
                for index in indexes
            ),
            tuple((str(index), groups[index % 5].id) for index in indexes),
        )


@skipUnless(os.environ.get("TACO_RUN_SCALE_TEST") == "1", "Explicit large PostgreSQL benchmark.")
class DeploymentScaleBenchmark(TestCase):
    @staticmethod
    def run_sync(source, provider):
        run, _ = queue_sync(None, source.source)
        process_one(provider, source=source.source)
        run.refresh_from_db()
        if run.status != SyncRun.Status.SUCCEEDED:
            raise AssertionError(run.error)

    def test_125000_users_and_10_fortigates(self):
        from resource import RUSAGE_SELF, getrusage

        self.assertEqual(connection.vendor, "postgresql", "Run the benchmark against an isolated PostgreSQL test database.")
        full_deploy = os.environ.get("TACO_SCALE_DEPLOY_ALL") == "1"
        gates = {}
        sources = []
        for source_index in range(2):
            source = DirectoryConnection.objects.create(name=f"Synthetic {source_index}", prepare_on_sync=True)
            sources.append(source)
            for slot in range(5):
                group = RemoteUserGroup.objects.create(connection=source, name=f"Target group {slot}")
                RemoteGroupRule.objects.create(group=group, source_group_id=f"group-{slot}")
                origin = f"https://gate-{source_index}-{slot}.example.test"
                gates[origin] = {"profiles": [{"name": "Campus", "groups": []}]}
                target = FortiGate.objects.create(name=f"Gate {source_index}-{slot}", origin=origin, vdom="root", profile="Campus")
                DeploymentPolicy.objects.create(
                    **scope(target), name="Guest", remote_group=group, vlan=217, allow_create=True,
                    prefix="TACO-Guest", group_limit=200, max_profile_groups=100, max_profile_keys=20_000,
                )

        def create(origin, vdom, token, ca_path, profile, group, vlan, keys, **options):
            gates[origin]["profiles"][0]["groups"].append({
                "name": group, "vlan": vlan, "key_count": len(keys),
                "key_names": [entry for entry, _, _, _ in keys],
                "key_client_limits": {entry: {"mode": mode, "maximum": maximum} for entry, _, mode, maximum in keys},
            })

        with TemporaryDirectory() as temporary:
            key = Path(temporary) / "psk.key"
            key.write_text("cd" * 32, encoding="ascii")
            with override_settings(PSK_KEY_FILE=key):
                started = perf_counter()
                for source_index, source in enumerate(sources):
                    self.run_sync(source, SyntheticDirectory(source_index, 62_500))
                import_seconds = perf_counter() - started
                self.assertEqual(RemotePsk.objects.count(), 125_000)

                started = perf_counter()
                for target in FortiGate.objects.all():
                    with patch("infrastructure.preview_schedule.read_inventory", return_value=gates[target.origin]):
                        result = preview_schedule.collect_result(target)
                    self.assertEqual(result["counts"], {"Add": 12_500})
                preview_seconds = perf_counter() - started

                started = perf_counter()
                for target in FortiGate.objects.all():
                    target.fortigatepreviewschedule_set.update(auto_apply=True, auto_pending_at=timezone.now())
                with (
                    patch("infrastructure.automatic.profile_request", side_effect=lambda target, **opts: deepcopy(gates[target.origin])),
                    patch("infrastructure.automatic.fortigate_access", return_value=nullcontext(("fixture", None))),
                    patch("infrastructure.automatic.fortigate.create_group_with_keys", side_effect=create),
                ):
                    for _ in gates:
                        self.assertTrue(automatic.process_one())
                    if full_deploy:
                        for step in range(650):
                            if not automatic.process_one():
                                break
                            if step and step % 100 == 0:
                                print(f"Simulated automatic batches processed: {step + 11}", flush=True)
                        else:
                            self.fail("The full simulation did not drain the automatic apply queue.")
                self.assertEqual(FortiGateKeyPlacement.objects.count(), 125_000 if full_deploy else 2000)
                expected_groups = 63 if full_deploy else 1
                self.assertTrue(all(len(gate["profiles"][0]["groups"]) == expected_groups for gate in gates.values()))
                apply_seconds = perf_counter() - started

                stable = RemotePsk.objects.get(connection=sources[0], external_id="30").ciphertext
                started = perf_counter()
                self.run_sync(sources[0], SyntheticDirectory(0, 62_500, changed=True))
                change_seconds = perf_counter() - started
                self.assertEqual(RemotePsk.objects.count(), 125_025)
                self.assertEqual(RemotePsk.objects.get(connection=sources[0], external_id="30").ciphertext, stable)

        print(
            f"Scale benchmark: import + prepare {import_seconds:.2f}s; 10 previews {preview_seconds:.2f}s; "
            f"{'full deployment' if full_deploy else 'first verified batch'} on 10 simulated gates {apply_seconds:.2f}s; "
            f"62,500-user resync with 25 arriving and 25 departing users {change_seconds:.2f}s; "
            f"peak process RSS {getrusage(RUSAGE_SELF).ru_maxrss / 1024:.1f} MiB",
        )
