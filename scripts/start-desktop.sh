#!/bin/sh
set -eu
umask 077

release=v0.1.0-rc.1
image="ghcr.io/thewifininja/taco:$release"
project="${TACO_DESKTOP_PROJECT:-taco-desktop}"
install_dir="${TACO_DESKTOP_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/taco-desktop}"
port="${TACO_DESKTOP_PORT:-8001}"

if ! docker info >/dev/null 2>&1; then
    echo 'Start Docker Desktop and run this command again.' >&2
    exit 1
fi
docker compose version >/dev/null

case "$(docker info --format '{{.Architecture}}')" in
    arm64|aarch64) export DOCKER_DEFAULT_PLATFORM="${DOCKER_DEFAULT_PLATFORM:-linux/amd64}" ;;
esac

mkdir -p "$install_dir"
cd "$install_dir"

# If the database already exists, use the installation that owns its keys.
if docker volume inspect "${project}_postgres" >/dev/null 2>&1; then
    for file in .env secrets/django_key secrets/database_password secrets/postgres_password \
                secrets/psk_key secrets/directory_key secrets/fortigate_key \
                secrets/tls.crt secrets/tls.key; do
        if [ ! -s "$file" ]; then
            echo "The $project database already exists. Set TACO_DESKTOP_DIR to its original setup folder and try again." >&2
            echo "The current setup folder is $PWD." >&2
            exit 1
        fi
    done
fi

base_url="https://raw.githubusercontent.com/thewifininja/TACO/$release"
staging=$(mktemp -d .taco-install.XXXXXX)
trap 'rm -rf "$staging"' EXIT

for file in compose.yaml docker/init-db.sh scripts/init-secrets.sh scripts/init-tls.sh; do
    if [ ! -s "$file" ]; then
        mkdir -p "$(dirname "$file")"
        curl --fail --silent --show-error --location "$base_url/$file" -o "$staging/file"
        if [ "$file" = docker/init-db.sh ]; then
            chmod 0555 "$staging/file"
        fi
        mv "$staging/file" "$file"
    fi
done

if [ ! -e .env ]; then
    printf 'TACO_IMAGE=%s\nTACO_PORT=%s\nTACO_BIND_IP=127.0.0.1\nTACO_TLS_MODE=direct\n' "$image" "$port" > .env
fi

printf '%s\n' 'Preparing the local TACO database and HTTPS keys.'
if ! sh scripts/init-secrets.sh > "$staging/initialization.log" 2>&1; then
    cat "$staging/initialization.log" >&2
    exit 1
fi
docker compose -p "$project" up -d --no-build --pull missing --wait --wait-timeout 180
address=$(docker compose -p "$project" port web 8000)
printf '\nOpen https://localhost:%s\n' "${address##*:}"
printf 'Docker Desktop project: %s\n' "$project"
printf 'Database volume: %s_postgres\n' "$project"
printf 'Setup files and persistent keys: %s\n' "$PWD"
printf 'Local HTTPS certificate: %s/secrets/tls.crt\n' "$PWD"
