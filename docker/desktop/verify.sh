#!/bin/sh
set -eu

export DESKTOP_PLUGIN_IMAGE=${1:?Pass the locally built extension image}
project="taco-desktop-verify-$$"
export TACO_EXTENSION_VOLUME_PREFIX="$project"
export TACO_EXTENSION_PORT=${TACO_EXTENSION_PORT:-18043}
temp=$(mktemp -d)
container=$(docker create "$DESKTOP_PLUGIN_IMAGE")
docker cp "$container:/compose.yaml" "$temp/compose.yaml"
docker rm -v "$container" >/dev/null

compose() {
    docker compose -f "$temp/compose.yaml" -p "$project" "$@"
}

cleanup() {
    result=$?
    if [ "$result" -ne 0 ]; then
        compose logs --no-color --tail 35 >&2 || true
    fi
    compose down --volumes >/dev/null 2>&1 || true
    rm -rf "$temp"
}
trap cleanup EXIT

start() {
    compose up -d --wait --wait-timeout 180
    compose exec -T web cat /run/taco-storage/secrets/tls.crt > "$temp/tls.crt"
    curl --fail --silent --show-error --cacert "$temp/tls.crt" \
        "https://localhost:$TACO_EXTENSION_PORT/healthz/" > /dev/null
}

start
test "$(compose exec -T web uname -m)" = "$(docker info --format '{{.Architecture}}')"
curl --fail --silent --show-error --location --cacert "$temp/tls.crt" \
    "https://localhost:$TACO_EXTENSION_PORT/sign-in/" > "$temp/setup.html"
grep -q 'Create an administrator' "$temp/setup.html"

compose exec -T web python manage.py shell -c '
from credentials import psk
from credentials.models import PskEvent
from django.contrib.auth import get_user_model
from directory.models import LocalIdentity

get_user_model().objects.create_user(username="desktop-test")
identity = LocalIdentity.objects.create(username="desktop-test", display_name="Desktop Test")
psk.save(identity.pk, None, "Dummy desktop test key 345!", PskEvent.Action.MANUAL, 0)
'
cp "$temp/tls.crt" "$temp/original.crt"
compose down
start
cmp "$temp/tls.crt" "$temp/original.crt"

compose exec -T web python manage.py shell -c '
from credentials import psk
from credentials.models import LocalPsk
from django.contrib.auth import get_user_model

assert get_user_model().objects.filter(username="desktop-test").exists()
key = LocalPsk.objects.get(identity__username="desktop-test")
assert psk.decrypt_local(key) == "Dummy desktop test key 345!"
'
compose down
docker volume rm "$project-keys" >/dev/null
if compose run --rm --no-deps initialize >"$temp/no-keys.log" 2>&1; then
    echo 'An existing database unexpectedly started without its original key volume.' >&2
    exit 1
fi
grep -q 'Restore its matching key volume' "$temp/no-keys.log"
echo 'Verified bootstrap, HTTPS, persistence and decryption after recreation, and missing-key protection.'
