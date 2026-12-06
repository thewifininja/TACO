#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."

if [[ ${TACO_RUNTIME:-} == container || -e /.dockerenv || -e /run/.containerenv ]]; then
    echo 'Update TACO using its container image.' >&2
    exit 1
fi

source .env.dev
exec .venv/bin/python -m taco.local_upgrade "$@"
