#!/usr/bin/env bash
# =============================================================================
# File: tests/real/runtime/swarm_chat_e2e.sh
# Usage: swarm_chat_e2e.sh MODEL.gguf OUT_DIR    (needs target/release/nexus-runtime and nexus-stuns built,
#        and a private IPv4 address 10.77.0.1 on this host, e.g. `ip addr add 10.77.0.1/32 dev lo` in a lab box;
#        set NEXUS_LAB_IP to use another private address)
# Purpose: SWM-11 end-to-end. Two real `nexus-runtime serve` nodes and a lab `nexus-stuns` (rendezvous + relay).
#          Node B shares the model and serves stages (inference on, scope all); node A runs
#          POST /v1/nexus/swarm/chat/completions (JSON, SSE, stop strings) with half the layers on B through the
#          relay, and compares with A's local /v1/chat/completions at temperature 0. Also checks refusals (tools:
#          422, no management token: 401).
#          NXLLM N4 graph nodes (2026-12-08): a router -> cluster -> peer graph compiled by the desktop library
#          drives the split through /v1/nexus/swarm/generate and must give the same answer.
#          NXLLM N4 exit gate (2026-12-08): when target/release/nexus-proxy exists, a real nexus-proxy fronts node A
#          (--runtime-url) and the same split request is served THROUGH THE PROXY (JSON and SSE must equal the
#          direct split answer; no token at the proxy: 401).
# Security: SECURITY-WARNING: INSECURE — DEV ONLY. `nexus-stuns --lab` answers private sources and
#          NEXUS_SWARM_PRIVATE_SERVERS=1 lets the nodes use a private-address server; both only for this lab.
#          The management token is random per run and never written out; temp files live in a mktemp folder.
# =============================================================================
set -euo pipefail
MODEL="$1"; OUT="$2"
BIN="$(cd "$(dirname "$0")/../../.." && pwd)/target/release"
IP="${NEXUS_LAB_IP:-10.77.0.1}"
W="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$W"' EXIT
mkdir -p "$OUT" "$W/a/models" "$W/b/models"
ln "$MODEL" "$W/a/models/m.gguf" 2>/dev/null || cp "$MODEL" "$W/a/models/m.gguf"
ln "$MODEL" "$W/b/models/m.gguf" 2>/dev/null || cp "$MODEL" "$W/b/models/m.gguf"
SRV_ID=$("$BIN/nexus-stuns" identity --key "$W/srv.pk8" | grep -oE '[0-9a-f]{64}' | head -1)
"$BIN/nexus-stuns" serve --lab --listen $IP:43478 --rendezvous-listen $IP:43479 --relay-listen $IP:43480 --key "$W/srv.pk8" > "$OUT/nexus-stuns.log" 2>&1 &
TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
for n in a b; do
  INF='{"enabled": false, "peers": "trusted"}'; [ "$n" = b ] && INF='{"enabled": true, "peers": "all"}'
  cat > "$W/$n/swarm.json" <<J
{"version": 1, "enabled": true, "consent_version": 1, "lan_listen": false, "seed": true,
 "inference": $INF,
 "stun_servers": ["$IP:43478"],
 "rendezvous": ["$SRV_ID@$IP:43479"], "relays": ["$SRV_ID@$IP:43480"]}
J
  cp "$W/$n/swarm.json" "$OUT/node-$n-swarm.json"
done
start() { # name port
  NEXUS_SWARM_SETTINGS="$W/$1/swarm.json" NEXUS_SWARM_PRIVATE_SERVERS=1 NEXUS_MANAGEMENT_TOKEN="$TOKEN" \
  NEXUS_GROWTH_LIMITS="$W/$1/gl.json" NEXUS_PASSIVE_TRAINING="$W/$1/pt.json" HOME="$W/$1" \
    "$BIN/nexus-runtime" serve --host 127.0.0.1 --port "$2" --models-dir "$W/$1/models" > "$OUT/node-$1-serve.log" 2>&1 &
}
start b 48802; start a 48801
st() { curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$1/v1/nexus/swarm/status"; }
for i in $(seq 1 120); do
  if st 48801 | grep -q '"relay_connected":true' && st 48802 | grep -q '"relay_connected":true'; then break; fi; sleep 1
done
# Both nodes join the model's swarm (manifest of the GGUF first), then A must know B.
for i in $(seq 1 300); do
  if st 48801 | grep -q '"swarms":\["' && st 48802 | grep -q '"swarms":\["' && ! st 48801 | grep -q '"peers":0'; then break; fi; sleep 1
done
st 48801 > "$OUT/node-a-status.json"; st 48802 > "$OUT/node-b-status.json"
sleep 5
H=(-s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json")
MSG='[{"role":"user","content":"Name three primary colors."}]'
curl "${H[@]}" -m 600 -d "{\"model\":\"m.gguf\",\"messages\":$MSG,\"max_tokens\":24,\"temperature\":0,\"nexus_swarm\":{\"stages\":1}}" http://127.0.0.1:48801/v1/nexus/swarm/chat/completions > "$OUT/split.json"
curl "${H[@]}" -m 600 -N -d "{\"model\":\"m.gguf\",\"messages\":$MSG,\"max_tokens\":24,\"temperature\":0,\"stream\":true,\"nexus_swarm\":{\"stages\":1}}" http://127.0.0.1:48801/v1/nexus/swarm/chat/completions > "$OUT/split-stream.sse"
curl "${H[@]}" -m 600 -d "{\"model\":\"m.gguf\",\"messages\":$MSG,\"max_tokens\":24,\"temperature\":0,\"stop\":[\",\"],\"nexus_swarm\":{\"stages\":1}}" http://127.0.0.1:48801/v1/nexus/swarm/chat/completions > "$OUT/split-stop.json"
curl "${H[@]}" -m 600 -d "{\"model\":\"m.gguf\",\"messages\":$MSG,\"max_tokens\":24,\"temperature\":0,\"tools\":[]}" -w '\nHTTP %{http_code}\n' http://127.0.0.1:48801/v1/nexus/swarm/chat/completions > "$OUT/refused-tools.txt"
curl -s -m 30 -H "Content-Type: application/json" -d "{\"model\":\"m.gguf\",\"messages\":$MSG}" -w '\nHTTP %{http_code}\n' http://127.0.0.1:48801/v1/nexus/swarm/chat/completions > "$OUT/no-token.txt"
curl "${H[@]}" -m 600 -d "{\"model\":\"m\",\"messages\":$MSG,\"max_tokens\":24,\"temperature\":0}" http://127.0.0.1:48801/v1/chat/completions > "$OUT/local.json"
# NXLLM N4: the same split request through a real nexus-proxy in front of node A (loopback only).
if [ -x "$BIN/nexus-proxy" ]; then
  NEXUS_MANAGEMENT_TOKEN="$TOKEN" "$BIN/nexus-proxy" --host 127.0.0.1 --port 48810 --runtime-url http://127.0.0.1:48801 \
    --db-path "$W/proxy.db" > "$OUT/proxy.log" 2>&1 &
  for i in $(seq 1 60); do curl -s -m 2 http://127.0.0.1:48810/health >/dev/null && break; sleep 1; done
  curl "${H[@]}" -m 600 -d "{\"model\":\"m.gguf\",\"messages\":$MSG,\"max_tokens\":24,\"temperature\":0,\"nexus_swarm\":{\"stages\":1}}" http://127.0.0.1:48810/v1/nexus/swarm/chat/completions > "$OUT/proxy-split.json"
  curl "${H[@]}" -m 600 -N -d "{\"model\":\"m.gguf\",\"messages\":$MSG,\"max_tokens\":24,\"temperature\":0,\"stream\":true,\"nexus_swarm\":{\"stages\":1}}" http://127.0.0.1:48810/v1/nexus/swarm/chat/completions > "$OUT/proxy-split-stream.sse"
  curl -s -m 30 -H "Content-Type: application/json" -d "{\"model\":\"m.gguf\",\"messages\":$MSG}" -w '\nHTTP %{http_code}\n' http://127.0.0.1:48810/v1/nexus/swarm/chat/completions > "$OUT/proxy-no-token.txt"
fi
# NXLLM N4 graph nodes: the desktop graph library (claude-ui/src/lib/swarmGraph.ts compileSwarmRun +
# desktopTasks.ts swarmGenerateBody) builds the request from router -> cluster -> peer nodes, exactly as "Run graph"
# does; it is sent to the route that button uses. Skipped when claude-ui's node_modules are missing.
UI="$(cd "$(dirname "$0")/../../.." && pwd)/claude-ui"
if [ -d "$UI/node_modules" ]; then
  (cd "$UI" && npx tsx -e '
import { addNode, compileSwarmRun, connect, emptyGraph } from "./src/lib/swarmGraph";
import { swarmGenerateBody } from "./src/lib/desktopTasks";
let g = addNode(addNode(addNode(emptyGraph, { id: "r", label: "Router", kind: "router", model: "m.gguf" }),
  { id: "c", label: "Cluster", kind: "cluster" }), { id: "p", label: "Peer", kind: "peer" });
g = connect(connect(g, "r", "c"), "c", "p");
const c = compileSwarmRun(g);
if (!("run" in c)) throw new Error(c.problem);
process.stdout.write(JSON.stringify(swarmGenerateBody({ model: c.run.model, prompt: "Name three primary colors.",
  stages: c.run.stages, maxTokens: 24, temperature: 0, seed: 0 })));
') > "$OUT/graph-body.json"
  curl "${H[@]}" -m 600 -d @"$OUT/graph-body.json" http://127.0.0.1:48801/v1/nexus/swarm/generate > "$OUT/graph-run.json"
fi
cat "$OUT/node-a-status.json"; echo
python3 - "$OUT" <<'PY'
import json, sys, pathlib
o = pathlib.Path(sys.argv[1])
split = json.loads((o / "split.json").read_text()); local = json.loads((o / "local.json").read_text())
stop = json.loads((o / "split-stop.json").read_text())
st = "".join(json.loads(l[6:])["choices"][0]["delta"].get("content", "") for l in (o / "split-stream.sse").read_text().splitlines() if l.startswith("data: {") and '"choices"' in l)
s, l = split["choices"][0]["message"]["content"], local["choices"][0]["message"]["content"]
checks = {
  "split answer equals local answer": s == l,
  "streamed answer equals split answer": st == s,
  "stream ends with [DONE]": (o / "split-stream.sse").read_text().rstrip().endswith("data: [DONE]"),
  "plan has a peer stage": any(p["where"] == "peer" for p in split["nexus_swarm"]["plan"]),
  "stop cuts before the comma": "," not in stop["choices"][0]["message"]["content"] and s.startswith(stop["choices"][0]["message"]["content"]) and stop["choices"][0]["finish_reason"] == "stop",
  "tools refused with 422": (o / "refused-tools.txt").read_text().strip().endswith("HTTP 422"),
  "no token refused with 401": (o / "no-token.txt").read_text().strip().endswith("HTTP 401"),
}
if (o / "proxy-split.json").exists():
  ps = json.loads((o / "proxy-split.json").read_text())["choices"][0]["message"]["content"]
  pst = "".join(json.loads(l[6:])["choices"][0]["delta"].get("content", "") for l in (o / "proxy-split-stream.sse").read_text().splitlines() if l.startswith("data: {") and '"choices"' in l)
  print("proxy:", repr(ps))
  checks["N4: split answer through nexus-proxy equals direct split"] = ps == s
  checks["N4: streamed answer through nexus-proxy equals split"] = pst == s and (o / "proxy-split-stream.sse").read_text().rstrip().endswith("data: [DONE]")
  checks["N4: no token at the proxy refused with 401"] = (o / "proxy-no-token.txt").read_text().strip().endswith("HTTP 401")
print("split:", repr(s)); print("local:", repr(l)); print("stop :", repr(stop["choices"][0]["message"]["content"]))
print("usage:", split["usage"], "seconds:", split["nexus_swarm"]["seconds"], "plan:", split["nexus_swarm"]["plan"])
if (o / "graph-run.json").exists():
  gb = json.loads((o / "graph-body.json").read_text()); gr = json.loads((o / "graph-run.json").read_text())
  print("graph:", repr(gr.get("text")), "plan:", gr.get("plan"))
  checks["N4: graph router->cluster->peer compiles to stages=1 on the shared model"] = gb.get("stages") == 1 and gb.get("model") == "m.gguf"
  checks["N4: graph run answer equals the split answer, with a peer stage"] = gr.get("text") == s and any(p.get("where") == "peer" for p in gr.get("plan", []))
for k, v in checks.items(): print(("PASS " if v else "FAIL ") + k)
sys.exit(0 if all(checks.values()) else 1)
PY
