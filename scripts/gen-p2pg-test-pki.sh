#!/usr/bin/env bash
# =============================================================================
# File: scripts/gen-p2pg-test-pki.sh
# Purpose: Makes a TEST-ONLY PKI of the same shape as crates/nexus-runtime/tests/p2pg_stage.rs (ADR-038 E4), for
#          manual runs (that test now makes its own with rcgen at run time, so nothing is committed): a
#          cluster CA, three node certificates (node-a head, node-b tail, node-c an outsider with a valid
#          certificate) and a certificate from a second, untrusted CA. Same shape as P2P-AI's
#          deploy/sharded/shard_e2e.py: EC P-256, SAN IP:127.0.0.1 + URI spiffe://p2p.test/peer/<id>.
# SECURITY-WARNING: TEST ONLY. Never commit the output (the docs secret scan T2-F20-03 refuses private keys) and
#          never use these keys anywhere else. 100-year validity so a manual test folder does not expire.
# Usage: scripts/gen-p2pg-test-pki.sh OUT_DIR   (required; pick a folder outside the repository)
# Requires: openssl 3.
# =============================================================================
set -euo pipefail
out="${1:?usage: gen-p2pg-test-pki.sh OUT_DIR}"
mkdir -p "$out"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
ca() { # name
  openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 36500 \
    -subj "/CN=p2pg test $1" -keyout "$out/$1.key" -out "$out/$1.pem" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
}
leaf() { # ca id
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -subj "/CN=$2" \
    -keyout "$out/$2.key" -out "$tmp/$2.csr" 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=IP:127.0.0.1,URI:spiffe://p2p.test/peer/%s\n' "$2" > "$tmp/$2.ext"
  openssl x509 -req -in "$tmp/$2.csr" -CA "$out/$1.pem" -CAkey "$out/$1.key" -CAcreateserial -days 36500 \
    -extfile "$tmp/$2.ext" -out "$out/$2.pem" 2>/dev/null
}
ca ca
ca otherca
leaf ca node-a
leaf ca node-b
leaf ca node-c
leaf otherca node-x
rm -f "$out"/*.srl
chmod 600 "$out"/*.key
echo "wrote $out"
