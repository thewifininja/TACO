from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from . import local_upgrade


def git(root, *args):
    return subprocess.run(
        ["git", *args], cwd=root, text=True, check=True, capture_output=True,
    ).stdout.strip()


class LocalUpgradeTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.state = self.root / "secrets/local-upgrade"
        self.enterContext(patch.multiple(local_upgrade, ROOT=self.root, STATE_DIR=self.state))
        self.enterContext(patch.object(local_upgrade, "unavailable_reason", return_value=""))

    def invoke(self, action):
        with patch.object(sys, "argv", ["upgrade-local", action]):
            local_upgrade.main()

    def test_fetches_the_tracked_branch_without_switching_the_checkout(self):
        origin = self.root / "origin.git"
        seed = self.root / "seed"
        checkout = self.root / "checkout"
        git(self.root, "init", "--bare", "--initial-branch=main", str(origin))
        git(self.root, "init", "--initial-branch=main", str(seed))
        git(seed, "-c", "user.name=TACO", "-c", "user.email=test@example.test", "commit", "--allow-empty", "-m", "old")
        git(seed, "remote", "add", "origin", str(origin))
        git(seed, "push", "origin", "main")
        git(self.root, "clone", str(origin), str(checkout))
        original = git(checkout, "rev-parse", "HEAD")
        git(seed, "-c", "user.name=TACO", "-c", "user.email=test@example.test", "commit", "--allow-empty", "-m", "new")
        target = git(seed, "rev-parse", "HEAD")
        git(seed, "push", "origin", "main")
        with patch.multiple(local_upgrade, ROOT=checkout, UPSTREAM=str(origin)):
            result = local_upgrade.revisions()
            self.assertEqual(result, {"branch": "main", "current": original, "target": target})
            self.assertEqual(git(checkout, "rev-parse", "HEAD"), original)
            git(checkout, "-c", "user.name=TACO", "-c", "user.email=test@example.test", "commit", "--allow-empty", "-m", "local")
            with self.assertRaisesRegex(local_upgrade.UpgradeError, "diverged"):
                local_upgrade.revisions()

    def test_refuses_an_upgrade_that_changed_after_check(self):
        self.state.mkdir(parents=True)
        local_upgrade.save_status("available", "Ready", branch="main", current="old", target="approved")
        result = {"branch": "main", "current": "old", "target": "new"}
        with patch.object(local_upgrade, "revisions", return_value=result), patch.object(local_upgrade, "apply_upgrade") as apply:
            error = StringIO()
            with redirect_stderr(error), self.assertRaises(SystemExit) as rejected:
                self.invoke("apply")
        self.assertEqual(rejected.exception.code, 1)
        self.assertIn("changed", error.getvalue())
        apply.assert_not_called()

    def test_detects_dirty_files_before_stopping_services(self):
        with patch.object(local_upgrade, "git", return_value="?? note.txt"), patch.object(local_upgrade, "systemctl") as services:
            with self.assertRaisesRegex(local_upgrade.UpgradeError, "local changes"):
                local_upgrade.apply_upgrade({})
        services.assert_not_called()

    def test_backup_failure_restarts_current_services_without_switching_code(self):
        self.state.mkdir(parents=True)
        details = {"branch": "main", "current": "old", "target": "new"}

        def git_response(*args, **kwargs):
            return "old" if args == ("rev-parse", "HEAD") else ""

        with (
            patch.object(local_upgrade, "git", side_effect=git_response) as git_call,
            patch.object(local_upgrade, "local_services", return_value=("web", "worker")),
            patch.object(local_upgrade, "backup_tool", return_value="pg_dump"),
            patch.object(local_upgrade, "command"),
            patch.object(local_upgrade, "postgres_backup", side_effect=local_upgrade.UpgradeError("backup failed")),
            patch.object(local_upgrade, "systemctl") as services,
        ):
            with self.assertRaisesRegex(local_upgrade.UpgradeError, "backup failed"):
                local_upgrade.apply_upgrade(details)
        self.assertEqual([call.args for call in services.call_args_list], [
            ("stop", "web"), ("stop", "worker"), ("start", "web", "worker"),
        ])
        self.assertFalse(any(call.args[0] == "merge" for call in git_call.call_args_list))

    def test_recovery_required_after_an_interrupted_update(self):
        self.state.mkdir(parents=True)
        local_upgrade.save_status("maintenance", "Migrating")
        with patch.object(local_upgrade, "revisions") as revisions:
            error = StringIO()
            with redirect_stderr(error), self.assertRaises(SystemExit):
                self.invoke("apply")
            self.assertIn("recover", error.getvalue())
        revisions.assert_not_called()
