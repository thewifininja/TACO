#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
root=$(pwd -P)

if [[ "$root" == *$'\n'* || "$root" == *$'\r'* ]]; then
    echo 'Choose a checkout path without line breaks.' >&2
    exit 1
fi

if [[ ${TACO_RUNTIME:-} == container || -e /.dockerenv || -e /run/.containerenv ]]; then
    echo 'Use Docker to manage the container services.' >&2
    exit 1
fi
test -f .env.dev
test -x .venv/bin/python

unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p -- "$unit_dir"
# Escape characters interpreted by the systemd unit parser.
working_directory=${root//%/%%}
command_path=${working_directory//\\/\\\\}
command_path=${command_path//\"/\\\"}

for role in web worker; do
    unit="$unit_dir/taco-local-$role.service"
    staging=$(mktemp "$unit_dir/.taco-unit.XXXXXX")
    trap 'rm -f -- "$staging"' EXIT
    cat > "$staging" <<UNIT
[Unit]
Description=TACO local $role

[Service]
WorkingDirectory=$working_directory
ExecStart="$command_path/scripts/run-local.sh" $role
Restart=on-failure
TimeoutStopSec=40min

[Install]
WantedBy=default.target
UNIT
    if [[ -e "$unit" ]] && ! cmp -s "$staging" "$unit"; then
        printf 'Local service already exists at %s. Preserve or update it manually.\n' "$unit" >&2
        exit 1
    fi
    install -m 644 -- "$staging" "$unit"
    rm -f -- "$staging"
    trap - EXIT
done
systemctl --user daemon-reload
printf '%s\n' 'Local service files installed. With PostgreSQL running and any previous TACO processes stopped, start the web and worker:'
printf '%s\n' 'systemctl --user start taco-local-web.service taco-local-worker.service'
