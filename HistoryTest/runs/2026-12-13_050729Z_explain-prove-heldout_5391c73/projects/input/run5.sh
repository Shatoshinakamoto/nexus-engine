#!/bin/bash
# NTI-108 port check: the ported `nexus explain --prove` on the held-out NTI-74 commit (clone /tmp/nti108/c74 at
# 1129b9a7), one run per test suite, each limited to the code its command builds and runs.
set -uo pipefail
N=/home/user/nexus-engine/claude-rust/target/debug/nexus
export CARGO_BUILD_JOBS=4 RUSTFLAGS=-Awarnings
cd /tmp/nti108/c74 || exit 1
CARGO_TARGET_DIR=/home/user/nexus-engine/target/nti108 $N explain 1129b9a7~1..HEAD --json --prove \
  --test "cargo test -q -p nexus-codescan -p nexus-embodb" --prove-path crates/nexus-codescan/src \
  --prove-path crates/nexus-embodb/src --sample 6 -o /tmp/nti108/r5/prove-nti74-crates.json
echo "crates rc=$?"
CARGO_TARGET_DIR=/home/user/nexus-engine/target/nti108cr $N explain 1129b9a7~1..HEAD --json --prove \
  --test "cargo test -q --manifest-path claude-rust/Cargo.toml -p claude-rust-core --lib --test nti74_pack_window" \
  --prove-path claude-rust --sample 6 -o /tmp/nti108/r5/prove-nti74-desktop.json
echo "desktop rc=$?"
# The clone must be exactly as before: no file left mutated.
git -C /tmp/nti108/c74 status --porcelain=v1 | tee /tmp/nti108/r5/clone-status.txt
test ! -s /tmp/nti108/r5/clone-status.txt && echo "clone clean"
python3 - <<'PY'
import json
for s in ("crates", "desktop"):
    p = json.load(open(f"/tmp/nti108/r5/prove-nti74-{s}.json"))["prove"]
    print(s, p["by_mark"], p["checked_and_reached_caught_pct"])
PY
