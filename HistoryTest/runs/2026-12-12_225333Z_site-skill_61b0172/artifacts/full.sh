#!/bin/bash
# NTI-48 evidence: learn three public Rust documentation folders live (slow pace, max 30 pages each), then run the
# skill-export gate on the result. Needs network through the cloud proxy (use_system_proxy + CA bundle).
set -euo pipefail
cd /home/user/nexus-engine
W=$(mktemp -d)
mkdir -p "$W/cat" "$W/gate"
cat > "$W/cat/sitelearn.json" <<'J'
{"enabled": true, "use_system_proxy": true, "extra_root_ca_file": "/root/.ccr/ca-bundle.crt", "max_pages_per_site": 30, "max_depth": 2, "min_host_delay_ms": 2000, "pages_per_tick": 30, "tick_secs": 120, "learn_documents": false}
J
B=target/debug/nexus-sitelearn
$B --dir "$W/cat" learn https://doc.rust-lang.org/cargo/commands/index.html --catdb cargo --category sites/cargo-commands --max-pages 30
$B --dir "$W/cat" learn https://rust-lang.github.io/rustup/index.html --catdb cargo --category sites/rustup-book --max-pages 30
$B --dir "$W/cat" learn https://doc.rust-lang.org/rustc/index.html --catdb cargo --category sites/rustc-book --max-pages 30
for i in 1 2 3 4 5; do $B --dir "$W/cat" run > /dev/null; done
$B --dir "$W/cat" status
python3 -I scripts/research/nti48_site_skill_gate.py --catdb target/debug/nexus-catdb --db "$W/cat/cargo.catdb" \
  --sites sites/cargo-commands,sites/rustup-book,sites/rustc-book --questions tests/fixtures/nti48/questions.json \
  --work "$W/gate" --out "$OUT_JSON"
