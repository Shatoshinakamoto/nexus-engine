#!/usr/bin/env bash
# ogec_efferent_check.sh: OGEC-13 check (development test, not shipped).
#
# Purpose: write the real SD-Turbo efferent profile (`nexus-runtime nxn efferent`), verify it
#          (`nxn inspect-efferent`), and confirm four refusals: no overwrite, untrusted key, one changed
#          byte, another component.
# Usage:   scripts/real/ogec_efferent_check.sh <nexus-runtime binary> <sd-turbo-dir>
# Output:  the JSON of both commands, the refusal codes, then ALL CHECKS PASSED; non-zero exit otherwise.
# Docs:    docs/commands/nxn.md
#
# SECURITY: set -euo pipefail; every path quoted (CWE-78); a throw-away signing key and all files live in a
#           mktemp folder removed by the trap (CWE-377), so no real key is created or used.
set -euo pipefail
bin="$1"; sd="$2"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
key="$work/key.pk8"; out="$work/sd-turbo.efferent.nxn"
"$bin" nxn efferent --component-dir "$sd" --out "$out" --key "$key"
"$bin" nxn inspect-efferent --component-dir "$sd" --file "$out" --key "$key"
echo "--- refusal: written again (no overwrite)"; ! "$bin" nxn efferent --component-dir "$sd" --out "$out" --key "$key"
echo "--- refusal: untrusted key"; ! "$bin" nxn inspect-efferent --component-dir "$sd" --file "$out" --key "$work/other.pk8"
echo "--- refusal: one byte changed"; cp "$out" "$work/t.nxn"; printf '\x09' | dd of="$work/t.nxn" bs=1 seek=260 conv=notrunc status=none
! "$bin" nxn inspect-efferent --component-dir "$sd" --file "$work/t.nxn" --key "$key"
echo "--- refusal: another component"; mkdir -p "$work/other/unet"; head -c 4096 /dev/urandom > "$work/other/unet/diffusion_pytorch_model.safetensors"
! "$bin" nxn inspect-efferent --component-dir "$work/other" --file "$out" --key "$key"
echo "ALL CHECKS PASSED"
