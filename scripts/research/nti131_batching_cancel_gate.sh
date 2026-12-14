#!/usr/bin/env bash
# Usage: scripts/research/nti131_batching_cancel_gate.sh <models-dir> <model-id> <report.json> [extra gate args]
# Run from the repository root after `cargo build --release -p nexus-runtime --bin nexus-runtime`.
# NTI-131 gate wrapper: release nexus-runtime with continuous batching on (NEXUS_BATCHING=1) on loopback, then the
# NTI-115 disconnect gate; stops only the runtime it started.
set -euo pipefail
models="$1"; model="$2"; report="$3"; shift 3
NEXUS_BATCHING=1 NEXUS_RUNTIME_CLAMP_MAX_TOKENS=1 ./target/release/nexus-runtime serve --models-dir "$models" --port 11500 \
  > "$(mktemp)" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
for _ in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:11500/health && break; sleep 1; done
python3 -I scripts/research/nti115_cancel_gate.py --pid "$pid" --model "$model" --report "$report" "$@"
echo "batching stats:"; curl -s http://127.0.0.1:11500/api/ps | python3 -I -c "import json,sys; d=json.load(sys.stdin); print(json.dumps([m.get('nexus_serving',{}).get('batching') for m in d.get('models',[])]))" || true
curl -s http://127.0.0.1:11500/health | python3 -I -c "import json,sys; d=json.load(sys.stdin); print('generations_stopped_on_disconnect', d.get('generations_stopped_on_disconnect'))"
