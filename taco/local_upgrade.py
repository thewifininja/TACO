"""Upgrade a local Python checkout under its host's user service manager."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
STATE_DIR = ROOT / "secrets" / "local-upgrade"
UPSTREAM = "https://github.com/thewifininja/TACO.git"
RECOVERY_STATES = {"maintenance", "recovery"}


class UpgradeError(Exception):
    pass


def is_container():
    return (
        os.environ.get("TACO_RUNTIME") == "container"
        or Path("/.dockerenv").exists()
        or Path("/run/.containerenv").exists()
        or bool(os.environ.get("container"))
    )


def unavailable_reason():
    if is_container():
        return "Install a new image through Docker Compose or update the Docker Desktop extension."
    if (
        sys.platform != "linux"
        or not shutil.which("systemd-run")
        or not (ROOT / ".env.dev").is_file()
        or not (ROOT / ".venv/bin/python").is_file()
    ):
        return "Local upgrades require a Linux Python checkout with the TACO user services configured."
    return ""


def read_status():
    try:
        return json.loads((STATE_DIR / "status.json").read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_status(state, message, **details):
    status = {"state": state, "message": message, **details}
    with tempfile.NamedTemporaryFile(mode="w", dir=STATE_DIR, delete=False) as staged:
        json.dump(status, staged)
    Path(staged.name).replace(STATE_DIR / "status.json")


def command(args, message, *, timeout=90, env=None):
    try:
        result = subprocess.run(
            args, cwd=ROOT, check=True, capture_output=True, text=True, timeout=timeout, env=env,
        )
    except (OSError, subprocess.TimeoutExpired, subprocess.CalledProcessError):
        raise UpgradeError(message) from None
    return result.stdout.strip()


def git(*args, message="Could not read the local Git checkout."):
    return command(["git", *args], message, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})


def revisions():
    checkout = git("rev-parse", "--show-toplevel")
    if Path(checkout).resolve() != ROOT.resolve():
        raise UpgradeError("TACO must be running from the root of its Git checkout.")
    branch = git("symbolic-ref", "--quiet", "--short", "HEAD", message="Check out a branch that tracks GitHub.")
    upstream = git(
        "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}",
        message="Set this branch to track its GitHub branch.",
    )
    if upstream != f"origin/{branch}" or git("remote", "get-url", "origin") not in {
        UPSTREAM, UPSTREAM.removesuffix(".git"),
        "git@github.com:thewifininja/TACO.git", "ssh://git@github.com/thewifininja/TACO.git",
    }:
        raise UpgradeError("This checkout must track the matching branch at the official TACO GitHub repository.")
    current = git("rev-parse", "HEAD")
    candidate = "refs/taco-upgrade/candidate"
    git("fetch", "--no-tags", "--no-recurse-submodules", UPSTREAM, f"+refs/heads/{branch}:{candidate}",
        message="Could not fetch the tracked branch from GitHub.")
    target = git("rev-parse", f"{candidate}^{{commit}}")
    git("merge-base", "--is-ancestor", current, target,
        message="The local branch is ahead of or has diverged from GitHub. Reconcile it before upgrading.")
    return {"branch": branch, "current": current, "target": target}


def systemctl(*args, message="Could not contact the local TACO user services.", timeout=90):
    return command(["systemctl", "--user", *args], message, timeout=timeout)


def local_services():
    services = (
        os.environ.get("TACO_UPGRADE_WEB_UNIT", "taco-local-web.service"),
        os.environ.get("TACO_UPGRADE_WORKER_UNIT", "taco-local-worker.service"),
    )
    if services[0] == services[1] or any(unit.startswith("-") or not unit.endswith(".service") for unit in services):
        raise UpgradeError("Configure distinct systemd user service names for the web app and worker.")
    for service in services:
        properties = systemctl(
            "show", "--property=LoadState,WorkingDirectory,Transient,ActiveState,ExecStart", service,
        )
        values = dict(line.split("=", 1) for line in properties.splitlines())
        if (
            values.get("LoadState") != "loaded"
            or values.get("Transient") != "no"
            or values.get("WorkingDirectory") != str(ROOT)
            or values.get("ActiveState") != "active"
            or str(ROOT / "scripts/run-local.sh") not in values.get("ExecStart", "")
        ):
            raise UpgradeError("Start the persistent TACO web and worker services for this checkout before upgrading.")
    return services


def backup_tool():
    tools = os.environ.get("TACO_PG_BIN")
    client = os.environ.get("TACO_PG_DUMP")
    if not client and tools and Path(tools, "pg_dump").is_file():
        client = str(Path(tools, "pg_dump"))
    client = client or shutil.which("pg_dump")
    if not client:
        raise UpgradeError("Install the PostgreSQL pg_dump client or set TACO_PG_DUMP in .env.dev.")
    command([client, "--version"], "The configured PostgreSQL backup tool is unavailable.")
    return client


def postgres_backup(client, path):
    password_file = os.environ.get("POSTGRES_PASSWORD_FILE")
    if not password_file:
        raise UpgradeError("Configure the local PostgreSQL password file before upgrading.")
    password = Path(password_file).read_text().strip()
    command(
        [
            client, "--no-password", "--format=custom", "--file", str(path),
            "--host", os.environ.get("POSTGRES_HOST", "db"),
            "--port", os.environ.get("POSTGRES_PORT", "5432"),
            "--username", os.environ.get("POSTGRES_USER", "taco"),
            "--dbname", os.environ.get("POSTGRES_DB", "taco"),
        ],
        "The PostgreSQL backup failed. TACO kept the existing checkout.",
        timeout=1800, env={**os.environ, "PGPASSWORD": password},
    )
    if not path.stat().st_size:
        raise UpgradeError("The PostgreSQL backup was empty. TACO kept the existing checkout.")


def wait_for_web(python):
    port = os.environ.get("TACO_LOCAL_PORT", "8000")
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            command(
                [python, "-c", "import sys; from taco.healthcheck import main; sys.exit(main(int(sys.argv[1])))", port],
                "The updated web service did not pass its health check.", timeout=5,
            )
            return
        except UpgradeError:
            time.sleep(2)
    raise UpgradeError("The updated web service did not pass its health check.")


def apply_upgrade(details):
    if git("status", "--porcelain"):
        raise UpgradeError("Save or commit your local changes before upgrading.")
    web, worker = local_services()
    client = backup_tool()
    attempt = Path(tempfile.mkdtemp(prefix="upgrade-", dir=STATE_DIR))
    requirements = attempt / "requirements.txt"
    requirements.write_text(git("show", f"{details['target']}:requirements.txt") + "\n")
    environment = attempt / "venv"
    python = str(environment / "bin/python")
    command([sys.executable, "-m", "venv", environment], "Could not prepare the new Python environment.", timeout=300)
    command(
        [python, "-m", "pip", "install", "--no-input", "-r", requirements],
        "Could not install the new Python dependencies. TACO is still running the previous version.", timeout=1800,
    )
    if git("status", "--porcelain") or git("rev-parse", "HEAD") != details["current"]:
        raise UpgradeError("The checkout changed while the update was prepared. Check GitHub again.")

    backup = attempt / "taco.dump"
    details["backup"] = str(backup.relative_to(ROOT))
    active_environment = STATE_DIR / "python"
    details["previous_environment"] = str(active_environment.resolve(strict=True)) if active_environment.is_symlink() else ".venv"
    (attempt / "upgrade.json").write_text(json.dumps(details, indent=2) + "\n")
    save_status("maintenance", "Stopping services and backing up PostgreSQL.", **details)
    try:
        # Stop web requests first and allow the worker to finish its current job.
        systemctl("stop", web)
        systemctl("stop", worker, timeout=2500)
        postgres_backup(client, backup)
    except (UpgradeError, OSError):
        systemctl("start", web, worker, message="Could not restart the existing TACO services.")
        save_status("failed", "The update stopped before changing the checkout. The existing services were started.")
        raise

    save_status("maintenance", "Applying the update and running migrations.", **details)
    git("merge", "--ff-only", "--no-overwrite-ignore", details["target"], message="Could not advance the checkout.")
    staged_environment = attempt / "active-venv"
    staged_environment.symlink_to(environment, target_is_directory=True)
    staged_environment.replace(active_environment)
    command([python, "manage.py", "migrate", "--noinput"], "Database migrations failed.", timeout=1800)
    command([python, "manage.py", "collectstatic", "--noinput"], "Collecting static files failed.", timeout=300)
    try:
        systemctl("start", web)
        wait_for_web(python)
        systemctl("start", worker)
        systemctl("is-active", "--quiet", worker, message="The updated worker failed to start.")
    except UpgradeError:
        systemctl("stop", web, worker, timeout=2500)
        raise
    save_status("updated", "TACO was updated and both services restarted.", **details)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "apply", "status"))
    action = parser.parse_args().action
    if reason := unavailable_reason():
        parser.exit(1, reason + "\n")
    if action == "status":
        print(json.dumps(read_status(), indent=2))
        return

    import fcntl

    os.umask(0o077)
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with (STATE_DIR / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.exit(1, "A local upgrade operation is already running.\n")
        previous = read_status()
        if previous.get("state") in RECOVERY_STATES:
            parser.exit(1, "Inspect the interrupted update and recover the installation before retrying.\n")
        save_status("checking", "Checking the tracked branch on GitHub.")
        try:
            details = revisions()
            if details["current"] == details["target"]:
                save_status("current", "This checkout is up to date.", **details)
            elif action == "check":
                save_status("available", "An update is available from GitHub.", **details)
            else:
                if previous.get("state") != "available" or any(previous.get(key) != value for key, value in details.items()):
                    raise UpgradeError("The available commit changed. Check GitHub again before upgrading.")
                save_status("preparing", "Preparing dependencies for the update.", **details)
                apply_upgrade(details)
        except (UpgradeError, OSError) as error:
            message = str(error) if isinstance(error, UpgradeError) else "Could not access the local upgrade files."
            latest = read_status()
            if latest.get("state") in RECOVERY_STATES:
                recovery = {
                    key: latest[key] for key in ("branch", "current", "target", "backup", "previous_environment")
                    if key in latest
                }
                save_status("recovery", message, **recovery)
            elif latest.get("state") != "failed":
                save_status("failed", message)
            parser.exit(1, message + "\n")
    print(read_status().get("message", ""))


if __name__ == "__main__":
    main()
