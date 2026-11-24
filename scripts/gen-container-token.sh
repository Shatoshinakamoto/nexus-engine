#!/usr/bin/env bash
# =============================================================================
# File: scripts/gen-container-token.sh
# Purpose: Generate a local 256-bit (64 hex character) bearer token file at
#          secrets/nexus_p2p_token for `docker compose up` and `docker run`
#          deployments of the NEXUS Engine container image.
# Inputs:  None (reads 32 random bytes from /dev/urandom).
# Outputs: Creates secrets/nexus_p2p_token if it does not already exist; exits 0
#          without modifying an existing file.
# Trust boundary: Local operator workstation filesystem (`secrets/`, ignored by
#          `.gitignore` and `.dockerignore`).
# Security controls:
#   - CWE-330 / NIST SP 800-53 SC-13: reads 32 bytes from OS CSPRNG (/dev/urandom).
#   - CWE-798 / NIST SP 800-53 IA-5: writes token to a file mount rather than
#     hard-coding credentials or passing tokens on process command lines.
#   - CWE-732 / NIST SP 800-53 AC-6: restricts parent directory to 0700 and sets
#     0444 on the secret file inside that 0700 directory so the container's
#     unprivileged user (uid 10001) can read the read-only bind mount while
#     other local host users cannot traverse `secrets/`.
# Dependencies: POSIX sh utilities (`head`, `od`, `tr`, `chmod`, `mkdir`) and `/dev/urandom`.
# =============================================================================
set -euo pipefail

cd "$(dirname "$0")/.."
token_file="secrets/nexus_p2p_token"

# SECURITY: refuse symlinks and never overwrite an existing operator token (CWE-59).
if [ -L "secrets" ] || [ -L "$token_file" ]; then
  echo "Error: secrets path must not be a symlink." >&2
  exit 1
fi
if [ -e "$token_file" ]; then
  echo "$token_file already exists; leaving it unchanged."
  exit 0
fi

# SECURITY: 0700 parent directory blocks traversal by other host accounts; 0444 file
# inside 0700 directory lets container uid 10001 read the mounted secret (CWE-732).
umask 077
mkdir -p secrets
chmod 0700 secrets
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$token_file"
chmod 0444 "$token_file"
echo "Created $token_file (keep it out of version control)."
