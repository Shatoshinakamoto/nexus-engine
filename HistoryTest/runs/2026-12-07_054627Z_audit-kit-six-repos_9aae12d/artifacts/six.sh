#!/usr/bin/env bash
# Prints `nexus-develop audit plan` for each attached repository (read-only; folder names only in the output).
set -euo pipefail
bin="$1"; shift
for r in "$@"; do echo "########## $(basename "$r")"; "$bin" audit plan --root="$r"; done
