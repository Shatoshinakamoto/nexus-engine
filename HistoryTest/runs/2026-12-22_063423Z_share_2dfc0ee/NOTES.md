# Notes for 2026-12-22_063423Z_share_2dfc0ee

## 2026-12-22 06:35 UTC

Script text (/tmp/csh24-run.sh):
#!/usr/bin/env bash
# CSH-24 check: nexus-share unit tests (real embodied and NXDB pack vectors), clippy, fmt, Cargo.lock in step, and a
# CLI pack/verify/install flow for both kinds plus a refused non-pack file.
set -euo pipefail
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
cargo metadata --locked --format-version 1 >/dev/null
cargo fmt -p nexus-share -- --check
cargo clippy -p nexus-share --all-targets --locked -- -D warnings
cargo test -p nexus-share --locked 2>&1 | grep -E "^test (packs|kinds)::|^test result"
cargo build -q -p nexus-share --bin nexus-share --locked
B="$PWD/target/debug/nexus-share"; T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir -p "$T/emb" "$T/nx"; mkdir -m 700 "$T/k"
cp crates/nexus-embodb/testdata/pack-v2-vector.json "$T/emb/notepad.nxemb"; echo "# Notepad pack" > "$T/emb/README.md"
python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])); open(sys.argv[2],"w").write(json.dumps(v["hybrid"]))' ../nexus-database/crates/nxdb/tests/data/nxdb-pack-vectors.json "$T/nx/body.json"
"$B" pack "$T/emb" --out "$T/pe" --kind embodied-pack --name notepad-pack --version 1.0.0 --title "Notepad pack" --summary "Atlas and skills" --licence MIT --key-dir "$T/k" >/dev/null
"$B" verify "$T/pe" | grep '"kind": "embodied-pack"'
"$B" install "$T/pe" --to "$T/ie" | grep '"ok": true'
"$B" pack "$T/nx" --out "$T/pn" --kind nxdb-pack --name ed-body --version 1.0.0 --title "Ed body" --summary "NXDB body pack" --licence MIT --key-dir "$T/k" >/dev/null
"$B" install "$T/pn" --to "$T/in" | grep '"ok": true'
echo '{"x":1}' > "$T/nx/body.json"
if "$B" pack "$T/nx" --out "$T/pbad" --kind nxdb-pack --name ed-body --version 1.0.1 --title Bad --summary Bad --licence MIT --key-dir "$T/k" 2>&1; then echo "FAIL non-pack accepted"; exit 1; fi
echo "PASS cli pack kinds"
