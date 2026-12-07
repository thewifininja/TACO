#!/bin/sh
set -eu
umask 077

# Serialize initialization and publish a complete set of keys with one rename.
exec 9>/run/taco-storage/.lock
flock -x 9
secrets=/run/taco-storage/secrets
if [ ! -d "$secrets" ]; then
    if [ -n "$(ls -A /var/lib/postgresql/data)" ]; then
        echo 'TACO PostgreSQL data already exists. Restore its matching key volume before starting TACO.' >&2
        exit 1
    fi

    staging=$(mktemp -d /run/taco-storage/.secrets.XXXXXX)
    trap 'rm -rf "$staging"' EXIT
    for name in django_key postgres_password database_password; do
        openssl rand -hex 48 > "$staging/$name"
    done
    for name in psk_key directory_key fortigate_key; do
        openssl rand -hex 32 > "$staging/$name"
    done
    if ! openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 365 \
        -subj /CN=localhost \
        -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
        -addext 'basicConstraints=critical,CA:FALSE' \
        -addext 'extendedKeyUsage=serverAuth' \
        -keyout "$staging/tls.key" -out "$staging/tls.crt" 2>"$staging/tls.log"; then
        cat "$staging/tls.log" >&2
        exit 1
    fi
    rm "$staging/tls.log"

    chown postgres "$staging/postgres_password"
    chown 10001:10001 "$staging/django_key" "$staging/psk_key" "$staging/directory_key" \
        "$staging/fortigate_key" "$staging/tls.key"
    chmod 0444 "$staging/database_password" "$staging/tls.crt"
    chmod 0755 "$staging"
    mv "$staging" "$secrets"
fi

for name in django_key postgres_password database_password psk_key directory_key fortigate_key tls.crt tls.key; do
    if [ ! -s "$secrets/$name" ]; then
        echo "TACO storage is missing $name. Restore the matching key volume before starting TACO." >&2
        exit 1
    fi
done
