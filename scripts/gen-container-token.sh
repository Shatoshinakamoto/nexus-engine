#!/usr/bin/env bash
# Creates secrets/nexus_p2p_token (64 hex chars from the OS random source) for `docker compose up`.
# The proxy container refuses to start without it. Never overwrites an existing token.
# SECURITY: directory 0700; file 0444 so the container's unprivileged user (uid 10001) can read the bind mount.
set -euo pipefail
cd "$(dirname "$0")/.."
f=secrets/nexus_p2p_token
if [ -e "$f" ]; then echo "$f already exists; leaving it unchanged."; exit 0; fi
umask 077
mkdir -p secrets
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$f"
chmod 0444 "$f"
echo "Created $f (keep it out of version control)."
