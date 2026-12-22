# Notes for 2026-12-22_060520Z_share_6f7245e

## 2026-12-22 06:05 UTC

Script copied to artifacts/csh25-run.sh. Counts: nexus-share lib 62 passed 0 failed (4 vote tests), bin/doc 1 passed, claude-rust share_cli 3 passed; CLI flow PASS (publisher vote not counted, bad label refused, junk rejected).

## 2026-12-22 06:06 UTC

Correction: the script could not be added to artifacts/ after recording (manifest is fixed). Its full text follows.
#!/usr/bin/env bash
# CSH-25 check: nexus-share unit tests, clippy, fmt, and a CLI vote/tally flow with four throwaway keys.
set -euo pipefail
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
cargo fmt -p nexus-share -- --check
cargo clippy -p nexus-share --all-targets --locked -- -D warnings
cargo test -p nexus-share --locked 2>&1 | grep -E "^test (vote|lease)::|^test result"
(cd claude-rust && cargo test --locked -p claude-rust-core --lib share_cli 2>&1 | grep -E "^test result")
cargo build -q -p nexus-share --bin nexus-share --locked
B="$PWD/target/debug/nexus-share"; T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir -p "$T/src"; printf -- '---\nname: demo-skill\ndescription: A demo skill\n---\n# Demo\n' > "$T/src/SKILL.md"
for k in pub a b c; do mkdir -m 700 "$T/k-$k"; done
"$B" pack "$T/src" --out "$T/pkg" --kind skill --name demo-skill --version 1.0.0 --title Demo --summary "A demo" --licence MIT --key-dir "$T/k-pub" >/dev/null
M="$T/pkg/manifest.json"
"$B" vote --manifest "$M" --key-dir "$T/k-a" --out "$T/va.json" --works --with qwen2.5-0.5b --note "loads fine" >/dev/null
"$B" vote --manifest "$M" --key-dir "$T/k-b" --out "$T/vb.json" --works --with qwen2.5-0.5b >/dev/null
"$B" vote --manifest "$M" --key-dir "$T/k-c" --out "$T/vc.json" --broken >/dev/null
"$B" vote --manifest "$M" --key-dir "$T/k-pub" --out "$T/vp.json" --works >/dev/null
if "$B" vote --manifest "$M" --key-dir "$T/k-a" --out "$T/vx.json" --works --with "bad label" 2>/dev/null; then echo "FAIL bad label accepted"; exit 1; fi
echo '{"junk":1}' > "$T/junk.json"
out="$("$B" votes --manifest "$M" "$T/va.json" "$T/vb.json" "$T/vc.json" "$T/vp.json" "$T/junk.json")"
echo "$out"
python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); t={x["with"]:x for x in d["tally"]}; assert d["rejected"]==1; assert (t["qwen2.5-0.5b"]["works"],t["qwen2.5-0.5b"]["broken"])==(2,0); assert (t[None]["works"],t[None]["broken"])==(0,1), "publisher vote must not count"; print("PASS cli vote flow")' "$out"
