#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077

mkdir -p secrets
chmod 0700 secrets
cert=secrets/tls.crt
key=secrets/tls.key

if [ ! -e "$cert" ] && [ ! -e "$key" ]; then
    staging=$(mktemp -d secrets/.tls.XXXXXX)
    trap 'rm -rf "$staging"' EXIT
    openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 365 \
        -subj /CN=localhost \
        -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1' \
        -addext 'basicConstraints=critical,CA:FALSE' \
        -addext 'extendedKeyUsage=serverAuth' \
        -keyout "$staging/tls.key" -out "$staging/tls.crt"
    chmod 0444 "$staging/tls.key" "$staging/tls.crt"
    ln "$staging/tls.key" "$key"
    ln "$staging/tls.crt" "$cert"
fi

if [ ! -s "$cert" ] || [ ! -s "$key" ]; then
    echo 'Restore the TLS certificate and private key as a pair in secrets/.' >&2
    exit 1
fi
if ! openssl x509 -in "$cert" -checkend 0 -noout >/dev/null; then
    echo 'The TACO TLS certificate expired. Replace secrets/tls.crt and secrets/tls.key as a pair.' >&2
    exit 1
fi
