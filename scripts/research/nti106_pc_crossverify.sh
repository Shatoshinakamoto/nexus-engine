#!/usr/bin/env bash
# =============================================================================
# File: scripts/research/nti106_pc_crossverify.sh
# Purpose: NTI-PC-106 Linux half: verify a hybrid (Ed25519 + ML-DSA-65) embodied pack signed on the owner's
#          Windows PC (nti106-pc-signed.zip: pc.nxpack + pc-public-key.json, public material only) with the Linux
#          build, and check that a wrong publisher key and a one-byte change are both refused.
# Usage:   scripts/research/nti106_pc_crossverify.sh PATH/TO/nexus-embodb DIR_WITH_EXTRACTED_ZIP
# Security: NEXUS_REQUIRE_PQ=1, so an Ed25519-only (v1) pack would be refused (CWE-347, NIST FIPS 204); the
#          tampered copy lives in a mktemp folder that is removed; no private key is read or written.
# =============================================================================
set -euo pipefail
BIN="$1"; DIR="$2"; KEY=018efe1c37ea965f108409f3fe27b74b7eb3e6f32e68118e9d27b08569ad644f
echo "sha256:"; sha256sum "$DIR/pc.nxpack" "$DIR/pc-public-key.json"
echo "== 1. verify with NEXUS_REQUIRE_PQ=1 and the PC's Ed25519 key (must pass)"
NEXUS_REQUIRE_PQ=1 "$BIN" pack-verify --in "$DIR/pc.nxpack" --trust "$KEY"
echo "exit=0"
echo "== 2. wrong trust key (must fail)"
if NEXUS_REQUIRE_PQ=1 "$BIN" pack-verify --in "$DIR/pc.nxpack" --trust "$(printf 'ab%.0s' $(seq 32))"; then echo "UNEXPECTED PASS"; exit 1; else echo "refused as expected"; fi
echo "== 3. one flipped byte in the middle of the file (must fail)"
T=$(mktemp -d); cp "$DIR/pc.nxpack" "$T/t.nxpack"
python3 -I -c "import sys; p=sys.argv[1]; b=bytearray(open(p,'rb').read()); b[len(b)//2]^=1; open(p,'wb').write(b)" "$T/t.nxpack"
if NEXUS_REQUIRE_PQ=1 "$BIN" pack-verify --in "$T/t.nxpack" --trust "$KEY"; then echo "UNEXPECTED PASS"; exit 1; else echo "refused as expected"; fi
rm -rf "${T:?}"
