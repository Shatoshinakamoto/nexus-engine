#!/usr/bin/env bash
# File: scripts/research/fast_anything_nexus_e2e.sh
#
# Purpose: NTI-40 plumbing test (docs/features/fast-anything.md). `nexus fast` runs the vendored fast-anything; it
# profiles the upstream fuzzy-dedupe Python example, then hands TASK.md on standard input to `nexus ... -` as its
# coding agent; the agent talks to a MOCK scripted model on loopback (scripts/research/scripted_reference_model.py)
# that writes upstream's reference port; fast-anything then builds and replays the recorded calls.
# A pass shows the hand-offs work. It is NOT a model-quality or speed result for any real model.
#
# Usage: scripts/research/fast_anything_nexus_e2e.sh   (from the nexus-engine checkout root)
# Needs: target/fast-anything/debug/fast-anything (python3 -I scripts/vendor/fast_anything_sync.py test builds it),
#        claude-rust/target/debug/nexus (cargo build -p claude-rust-core --bin nexus in claude-rust), python3, cargo.
# Security: works in a fresh mktemp folder (never the checkout); the mock binds 127.0.0.1 only; no secrets are used;
# the agent's commands are refused (stdin is not a terminal), only its file edit inside the port crate is applied.
set -euo pipefail
R="$(pwd)"
NEXUS="$R/claude-rust/target/debug/nexus"
export NEXUS_FAST_ANYTHING_BIN="$R/target/fast-anything/debug/fast-anything"
EX="$R/third_party/fast-anything/examples/fuzzy-dedupe"
[ -x "$NEXUS" ] && [ -x "$NEXUS_FAST_ANYTHING_BIN" ] || { echo "build nexus and fast-anything first (see header)" >&2; exit 2; }
E="$(mktemp -d)"
mkdir -p "$E/app"
cp "$EX/app.py" "$EX/fuzzy.py" "$E/app/"
python3 -I "$R/scripts/research/scripted_reference_model.py" "$EX/reference/lib.rs" "$E/port" "$E/model-requests.json" &
SRV=$!
# SECURITY: always stop the mock server, and remove the scratch folder, however the script ends.
trap 'kill "$SRV" 2>/dev/null || true; rm -rf "$E"' EXIT
for _ in $(seq 50); do [ -s "$E/port" ] && break; sleep 0.1; done
PORT="$(cat "$E/port")"
echo "== nexus fast --version"; "$NEXUS" fast --version
echo "== nexus fast scan"; "$NEXUS" fast -C "$E/app" scan -- python3 app.py
echo "== nexus fast port --agent nexus (MOCK scripted model on loopback)"
rc=0
"$NEXUS" fast -C "$E/app" port --attempts 1 \
  --agent "$NEXUS --endpoint http://127.0.0.1:$PORT --model mock-scripted-reference --mode auto-edit --no-save --max-steps 4 -" || rc=$?
echo "port rc=$rc"
echo "== nexus fast status"; "$NEXUS" fast -C "$E/app" status || true
echo "== mock model requests"; cat "$E/model-requests.json"; echo
echo "== agent log"; find "$E/app/.fast" -name agent.log -exec tail -5 {} \;
echo "== stdin task refusals"
printf '' | "$NEXUS" --endpoint "http://127.0.0.1:$PORT" --model m --no-save - && { echo "empty task was accepted" >&2; exit 1; } || true
head -c 300000 /dev/zero | tr '\0' a | "$NEXUS" --endpoint "http://127.0.0.1:$PORT" --model m --no-save - && { echo "oversize task was accepted" >&2; exit 1; } || true
echo "== missing fast-anything"
NEXUS_FAST_ANYTHING_BIN=relative/fast-anything "$NEXUS" fast --version && { echo "relative bin was accepted" >&2; exit 1; } || true
exit "$rc"
