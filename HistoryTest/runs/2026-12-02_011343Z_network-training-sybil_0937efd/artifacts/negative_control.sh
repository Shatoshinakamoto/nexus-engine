#!/usr/bin/env bash
# Negative control for the NT-10 Sybil lab: admit all new signers (no strict-minority rule) and drop the input-count
# checks; the lab's "points the honest way" check must then FAIL. Restores the sources afterwards. Exit 0 = the
# control failed as expected (the Sybil control is load-bearing).
set -euo pipefail
cd crates/nexus-runtime
tmp="$(mktemp -d)"
cp src/network_training.rs tests/network_training_sybil_lab.rs "$tmp/"
restore() { cp "$tmp/network_training.rs" src/; cp "$tmp/network_training_sybil_lab.rs" tests/; rm -rf "$tmp"; }
trap restore EXIT
python3 - <<'PY'
p='src/network_training.rs'; s=open(p).read()
s=s.replace("        room.min(self.max_new_signers)\n","        let _ = room;\n        6\n",1); open(p,'w').write(s)
p='tests/network_training_sybil_lab.rs'; s=open(p).read()
s=s.replace('assert_eq!(r2.report["inputs"], 5);','',1)
s=s.replace('assert_eq!(st.pending.len(), policy.new_pending_cap() - 2);','',1)
open(p,'w').write(s)
PY
# The output goes to a file first: `grep -q` closing a pipe early would fail the pipeline under pipefail.
out="$tmp/out.log"
cargo test -q --test network_training_sybil_lab >"$out" 2>&1 || true
cat "$out"
if grep -q "the Sybil minority dragged the round" "$out"; then
  echo "NEGATIVE CONTROL: round dragged without the minority rule (expected)"; exit 0
fi
echo "NEGATIVE CONTROL DID NOT FAIL: the lab would be vacuous"; exit 1
