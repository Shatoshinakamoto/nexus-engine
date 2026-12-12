#!/bin/bash
# NTI-84 regression: crates touched by the redactor move and the importer.
set -euo pipefail
cd /home/user/nexus-engine
cargo test -p nexus-redact -p nexus-catdb 2>&1
cd claude-rust
cargo build -q -p claude-rust-core --bin nexus 2>&1
cargo test -p claude-rust-core --lib 2>&1
cargo test -p claude-rust-core --test nti74_pack_window --test parity 2>&1
cd ..
out=$(mktemp -d)
python3 -I scripts/research/nti5_pack_compare.py claude-rust/target/debug/nexus crates/nexus-catdb "$out" 2>&1
python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(json.dumps({k:v for k,v in d.items() if 'leak' in k.lower() or 'secret' in k.lower()},indent=1)[:2000])" "$out/compare.json"
