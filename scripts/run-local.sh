#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
source .env.dev

python=.venv/bin/python
if [[ -L secrets/local-upgrade/python ]]; then
    python=secrets/local-upgrade/python/bin/python
fi

case "${1:-}" in
    web)
        exec "$python" -m gunicorn taco.wsgi:application --bind "127.0.0.1:${TACO_LOCAL_PORT:-8000}"
        ;;
    worker)
        exec "$python" manage.py runworker
        ;;
    *)
        echo 'Specify web or worker.' >&2
        exit 2
        ;;
esac
