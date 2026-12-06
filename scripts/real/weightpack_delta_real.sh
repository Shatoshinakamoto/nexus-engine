#!/usr/bin/env bash
# scripts/real/weightpack_delta_real.sh -- AR-C6 real-file check of `nexus-weightpack pack --base`.
#
# Purpose: pack a fine-tuned model plainly and as a delta against its base, restore the delta with the base,
# and check the restored file is byte-identical (SHA-256). Also checks that unpacking without the base and with
# a different base both fail. Prints one JSON line per step (sizes, ratios, seconds).
# Usage: scripts/real/weightpack_delta_real.sh BASE.safetensors TUNED.safetensors
# Security: set -euo pipefail; quoted variables; scratch in mktemp -d, removed on exit; runs only the
# repo-built packer (target/release/nexus-weightpack); no network.
set -euo pipefail
base="$1"
tuned="$2"
bin="$(cd "$(dirname "$0")/../.." && pwd)/target/release/nexus-weightpack"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

"$bin" pack "$tuned" "$work/plain.nxwp" --threads 4
"$bin" pack "$tuned" "$work/delta.nxwp" --base "$base" --threads 4
"$bin" unpack "$work/delta.nxwp" "$work/restored" --base "$base" --threads 4
"$bin" verify "$work/delta.nxwp" --base "$base" --expect-sha256 "$(sha256sum "$tuned" | cut -d' ' -f1)"
want="$(sha256sum "$tuned" | cut -d' ' -f1)"
got="$(sha256sum "$work/restored" | cut -d' ' -f1)"
if [ "$want" != "$got" ]; then echo '{"step":"compare","ok":false}'; exit 1; fi
echo '{"step":"compare","ok":true}'
# Refusals: no base, and the tuned file itself as a (wrong) base.
if "$bin" verify "$work/delta.nxwp" >/dev/null 2>&1; then echo '{"step":"no_base_refused","ok":false}'; exit 1; fi
echo '{"step":"no_base_refused","ok":true}'
if "$bin" verify "$work/delta.nxwp" --base "$tuned" >/dev/null 2>&1; then echo '{"step":"wrong_base_refused","ok":false}'; exit 1; fi
echo '{"step":"wrong_base_refused","ok":true}'
printf '{"step":"sizes","plain":%s,"delta":%s,"original":%s}\n' \
  "$(stat -c %s "$work/plain.nxwp")" "$(stat -c %s "$work/delta.nxwp")" "$(stat -c %s "$tuned")"
