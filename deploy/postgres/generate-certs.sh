#!/usr/bin/env bash
# Generate a self-signed certificate for the loopback PostgreSQL service.
# sslmode=require encrypts the connection but does not verify this certificate;
# replace it with your organisation's certificate where PKI verification is
# required.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
certs="$here/certs"
mkdir -p "$certs"

if [[ -s "$certs/server.crt" && -s "$certs/server.key" ]]; then
    echo "certificate already exists: $certs" >&2
    exit 0
fi

umask 077
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 825 \
    -subj "/CN=axyron-postgres" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout "$certs/server.key" -out "$certs/server.crt"

# The official postgres image runs as uid/gid 999; PostgreSQL refuses keys
# readable by anyone else.
chown 999:999 "$certs/server.key" "$certs/server.crt" 2>/dev/null || true
chmod 600 "$certs/server.key"
chmod 644 "$certs/server.crt"
echo "wrote $certs/server.crt and $certs/server.key"
