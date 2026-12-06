#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077

mkdir -p secrets
chmod 0700 secrets

for name in django_key postgres_password database_password psk_key directory_key fortigate_key; do
    path="secrets/$name"
    if [ ! -e "$path" ]; then
        case "$name" in
            psk_key|directory_key|fortigate_key) length=32 ;;
            *) length=48 ;;
        esac
        (set -C; openssl rand -hex "$length" > "$path")
    fi
    if [ ! -s "$path" ]; then
        printf '%s is empty. Restore it or remove the empty file to initialize again.\n' "$path" >&2
        exit 1
    fi
    # Each container reads its own bind-mounted file as its service user.
    chmod 0444 "$path"
done

sh scripts/init-tls.sh
