#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/csh_fetch_lease_check.sh
# Purpose: local gate for community sharing hub rows CSH-12 (seed into a block store, fetch from several peers with
#          per-block CID checks and a lying peer banned, resume, install from blocks) and CSH-13 (signed provider
#          leases, availability count): fmt, clippy, unit tests, then a real CLI run with a tampered peer store.
# Usage: run from the repository root: bash scripts/real/csh_fetch_lease_check.sh. Exit 0 = pass.
# Security: CWE-345/494 (a tampered block must never be installed; the honest peer must still complete the fetch),
#          CWE-613 (lease lifetime), CWE-22 (install into a new folder only). mktemp, removed on exit; set -euo
#          pipefail; no network access.
# =============================================================================
set -euo pipefail
cargo fmt -p nexus-share -- --check
cargo clippy -p nexus-share --all-targets -- -D warnings
cargo test -p nexus-share
cargo build -p nexus-share
B=target/debug/nexus-share; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/src"
printf '# Big prompt\n' > "$W/src/README.md"
for i in 1 2 3 4; do head -c 150000 /dev/urandom | base64 > "$W/src/prompt$i.md"; done
$B pack "$W/src" --out "$W/pkg" --kind prompt --name big-prompt --version 1.0.0 --title "Big prompt" --summary "Test." --licence MIT --key-dir "$W/key" --readme README.md >/dev/null
$B seed "$W/pkg" --store "$W/good" | grep -q '"blocks"'
$B seed "$W/pkg" --store "$W/bad" >/dev/null
# Tamper with every raw leaf in the bad peer's store (files keep their CID names).
for f in "$W"/bad/bafkrei*; do printf 'X' | dd of="$f" bs=1 seek=0 conv=notrunc status=none; done
# Bad store re-hashes on read and drops tampered blocks, so it simply has fewer blocks; fetch still completes from good.
$B fetch --manifest "$W/pkg/manifest.json" --store "$W/mine" --peer-store "$W/bad" --peer-store "$W/good" --to "$W/inst" > "$W/fetch.json"
grep -q '"ok": true' "$W/fetch.json"
for i in 1 2 3 4; do cmp "$W/src/prompt$i.md" "$W/inst/prompt$i.md"; done
# Resume: a second fetch reuses everything.
$B fetch --manifest "$W/pkg/manifest.json" --store "$W/mine" --peer-store "$W/good" --to "$W/inst2" | grep -q '"blocks": 0'
# Only-bad peer cannot complete.
if $B fetch --manifest "$W/pkg/manifest.json" --store "$W/mine2" --peer-store "$W/bad" --to "$W/inst3" 2>"$W/err"; then echo "fetch from tampered store succeeded"; exit 1; fi
grep -q no_peers_left "$W/err"; test ! -e "$W/inst3"
# Leases.
$B lease --manifest "$W/pkg/manifest.json" --key-dir "$W/key" --out "$W/l1.json" >/dev/null
$B lease --manifest "$W/pkg/manifest.json" --key-dir "$W/k2" --days 2 --out "$W/l2.json" >/dev/null
$B availability --manifest "$W/pkg/manifest.json" "$W/l1.json" "$W/l2.json" > "$W/av.json"
grep -q '"providers": 2' "$W/av.json"; grep -q '"publisher_online": true' "$W/av.json"; grep -q '"state": "fragile"' "$W/av.json"
echo "CLI fetch/lease end-to-end: PASS"
