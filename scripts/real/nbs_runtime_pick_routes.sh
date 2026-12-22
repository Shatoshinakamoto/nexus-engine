#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_runtime_pick_routes.sh
# Purpose: real check of `GET /v1/nexus/bench/pick` (NBS-47) in a built `nexus-runtime serve`: with results signed by
#          this computer's key, the runtime names the smallest weight file in its models folder that meets a minimum
#          score; without the two settings it answers 409 and reads nothing.
#          With NBS_REAL_DIR (rec/ with real signed results incl. gsm8k.json, models/ with the real weight file) the
#          real model is picked at its real score, refused one point above, and then ANSWERS a chat request under
#          the picked name; and the desktop card's own code (claude-ui lib/benchPick.ts and the bridge path table)
#          builds the request and reads the reply, when claude-ui's packages are installed.
# Inputs: NEXUS_RUNTIME_BIN, NEXUS_BENCH_BIN, NEXUS_SHARE_BIN (built binaries); NBS_REAL_DIR (optional).
# Security: throw-away token and keys from a CSPRNG in an owner-only temporary folder removed on exit; the token is
#          never printed (CWE-532); loopback only, no GPU; only the runtimes started here are stopped (by PID).
# Exit codes: 0 pass; anything else = the check named in the last line failed.
# Dependencies: bash, curl, python3, openssl; optional: claude-ui/node_modules (tsx) for the desktop card step.
# =============================================================================
set -euo pipefail
: "${NEXUS_RUNTIME_BIN:?}" "${NEXUS_BENCH_BIN:?}" "${NEXUS_SHARE_BIN:?}"
umask 077
W="$(mktemp -d)"; PID=""
stop() { [[ -n "$PID" ]] && kill "$PID" 2>/dev/null || true; wait 2>/dev/null || true; PID=""; }
cleanup() { stop; rm -rf -- "$W"; }
trap cleanup EXIT
fail() { echo "FAILED: $1"; tail -n 20 "$W/rt.log" 2>/dev/null || true; exit 1; }
mkdir "$W/home" "$W/models" "$W/rec"
export HOME="$W/home" # SECURITY: the person's real settings are never read or changed
RT="$NEXUS_RUNTIME_BIN"; B="$NEXUS_BENCH_BIN"; S="$NEXUS_SHARE_BIN"
TOKEN="$(openssl rand -hex 24)"
call() { curl -sS --noproxy '*' -m 120 "$@"; }
auth() { call -H "Authorization: Bearer $TOKEN" "$@"; }
# start MODELS_DIR [KEY RESULTS_DIR]: one runtime on a fresh port.
start() {
  stop
  PORT=$((20000 + RANDOM % 20000)); URL="http://127.0.0.1:$PORT"
  NEXUS_MANAGEMENT_TOKEN="$TOKEN" NEXUS_BENCH_PICK_KEY="${2:-}" NEXUS_BENCH_PICK_RESULTS="${3:-}" \
    "$RT" serve --models-dir "$1" --port "$PORT" >"$W/rt.log" 2>&1 & PID=$!
  for _ in $(seq 100); do call -f "$URL/health" >/dev/null 2>&1 && return 0; sleep 0.3; done
  fail "the runtime did not start"
}
Q="benchmark=gsm8k"

# Three weight files: 1,000 bytes, 300 KiB (more than one chunk), 600 KiB; plus things that are not models.
head -c 1000 /dev/urandom >"$W/models/small.gguf"
head -c $((300 * 1024)) /dev/urandom >"$W/models/middle.gguf"
head -c $((600 * 1024)) /dev/urandom >"$W/models/large.safetensors"
echo x >"$W/models/notes.txt"; ln -s "$W/models/large.safetensors" "$W/models/link.gguf"
# sign NAME FILE RIGHT KEYDIR CREATED_AT: a 100-item gsm8k result for the file's content id.
sign() {
  python3 -I - "$("$S" cid "$W/models/$2" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["cid"])')" \
    "$3" "$5" >"$W/$1.src" <<'PY'
import json, sys
cid, right, at = sys.argv[1], int(sys.argv[2]), sys.argv[3]
print(json.dumps({"format": "nexus-bench-result-v1", "model_cid": cid, "model_name": "gate", "benchmark": "gsm8k",
    "benchmark_version": "1", "data_sha256": "a" * 64, "config": {"shots": 0, "chain_of_thought": True, "tools": False,
    "thinking": "off", "temperature_milli": 0, "seed": 1, "harness": "gate", "harness_version": "1"},
    "value_micro": right * 10000, "n_items": 100, "item_scores_micro": [1000000 * (i < right) for i in range(100)],
    "hardware": "cpu-avx2-32g", "created_at": at}))
PY
  "$B" sign-result "$W/$1.src" --key-dir "$W/$4" --out "$W/rec/$1.json" >/dev/null
}
DAY="$(date -u -d '1 day ago' +%Y-%m-%dT%H:%M:%SZ)"
sign s small.gguf 40 k-me "$DAY"; sign m middle.gguf 70 k-me "$DAY"; sign l large.safetensors 90 k-me "$DAY"
sign o small.gguf 99 k-other "$DAY"
key_of() { python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["sig"]["public_key"])' "$1"; }
ME="$(key_of "$W/rec/s.json")"

start "$W/models"
code="$(auth -o "$W/off.json" -w '%{http_code}' "$URL/v1/nexus/bench/pick?$Q&min=0.5")"
[[ "$code" == 409 ]] && grep -q not_configured "$W/off.json" || fail "unset settings answered $code"
start "$W/models" "$ME"
code="$(auth -o "$W/half.json" -w '%{http_code}' "$URL/v1/nexus/bench/pick?$Q&min=0.5")"
[[ "$code" == 409 ]] && grep -q half_configured "$W/half.json" || fail "half settings answered $code"
echo "off without both settings (409)"

start "$W/models" "$ME" "$W/rec"
code="$(call -o /dev/null -w '%{http_code}' "$URL/v1/nexus/bench/pick?$Q&min=0.5")"
[[ "$code" == 401 || "$code" == 403 ]] || fail "no token answered $code"
# expect QUERY NAME|none [REASON_OF_SMALL]
expect() {
  auth "$URL/v1/nexus/bench/pick?$Q&$1" >"$W/a.json"
  python3 -I - "$W/a.json" "$2" "${3:-}" <<'PY' || fail "pick $1: $(cat "$W/a.json")"
import json, sys
v = json.load(open(sys.argv[1])); want, why = sys.argv[2], sys.argv[3]
assert v["ok"] and v["models"] == 3 and v["skipped_files"] == 0, v
assert (v["pick"] or {}).get("name", "none") == want, v
if why:
    assert {r["name"]: r["reason"] for r in v["refused"]}["small"] == why, v
PY
}
expect "min=0.3" small
expect "min=0.65" middle below_minimum
expect "min=0.9" large
expect "min=0.95" none below_minimum
expect "min=0.65&confident=true" large
expect "min=0.3&hardware=gpu-24g" none no_result
grep -q '"hashed":0' "$W/a.json" || fail "content ids were not remembered"
echo "smallest passing model named; another key's 99 % ignored; interval and hardware respected; ids remembered"
for bad in "min=nan" "min=0.5&min_items=0" "min=0.5&max_age_days=99999" "min=0.5&extra=1"; do
  code="$(auth -o /dev/null -w '%{http_code}' "$URL/v1/nexus/bench/pick?$Q&$bad")"
  [[ "$code" == 422 || "$code" == 400 ]] || fail "$bad answered $code"
done
code="$(auth -o "$W/u.json" -w '%{http_code}' "$URL/v1/nexus/bench/pick?benchmark=no-such&min=0.5")"
[[ "$code" == 422 ]] && grep -q unknown_benchmark "$W/u.json" || fail "unknown benchmark answered $code"
sign m2 middle.gguf 20 k-me "$(date -u -d '1 hour ago' +%Y-%m-%dT%H:%M:%SZ)"
auth "$URL/v1/nexus/bench/pick?$Q&min=0.65" | grep -q '"name":"large"' || fail "a newer bad run did not count"
echo "bad queries refused; the newest run decides without a restart"

if [[ -n "${NBS_REAL_DIR:-}" ]]; then
  KEY="$(key_of "$NBS_REAL_DIR/rec/gsm8k.json")"
  read -r AT BELOW ABOVE WANT < <(python3 -I - "$NBS_REAL_DIR/rec/gsm8k.json" <<'PY'
import json, sys
g = json.load(open(sys.argv[1])); v = g["value_micro"] / 1e6
print(g["created_at"], v, v + 0.01, g["model_cid"])
PY
  )
  start "$NBS_REAL_DIR/models" "$KEY" "$NBS_REAL_DIR/rec"
  auth "$URL/v1/nexus/bench/pick?$Q&min=$BELOW&max_age_days=3650" >"$W/real.json"
  NAME="$(python3 -I - "$W/real.json" "$WANT" <<'PY'
import json, sys
v = json.load(open(sys.argv[1])); p = v["pick"]
assert p and p["model_cid"] == sys.argv[2] and v["hashed"] == 1, v
print(p["name"])
PY
  )" || fail "real pick: $(cat "$W/real.json")"
  auth "$URL/v1/nexus/bench/pick?$Q&min=$ABOVE&max_age_days=3650" | grep -q '"pick":null' || fail "real floor"
  # The picked name is a name the runtime serves: one short real answer.
  auth -H 'Content-Type: application/json' -m 300 "$URL/v1/chat/completions" \
    -d "{\"model\":\"$NAME\",\"max_tokens\":8,\"messages\":[{\"role\":\"user\",\"content\":\"Say hi.\"}]}" >"$W/chat.json"
  python3 -I - "$W/chat.json" <<'PY' || fail "chat with the picked model: $(head -c 400 "$W/chat.json")"
import json, sys
v = json.load(open(sys.argv[1])); assert v["choices"][0]["message"]["content"].strip(), v
PY
  echo "real model: $NAME picked at its real GSM8K score, refused one point above, and it answered a chat request"
  # The desktop card (claude-ui BenchPick, NBS-47): its own form check and path builder make the request, and its
  # own answer check reads the runtime's reply. Skipped (and said so) when claude-ui's packages are not installed.
  UI="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../claude-ui" && pwd)"
  if [[ -x "$UI/node_modules/.bin/tsx" ]]; then
    ui() { (cd "$UI" && ./node_modules/.bin/tsx -e "$1" "${@:2}"); }
    PCT="$(python3 -I -c 'import sys; print(f"{float(sys.argv[1]) * 100:.4f}")' "$BELOW")"
    UPATH="$(ui 'import { resolveEndpoint, RUNTIME_ENDPOINTS } from "./src/shared/endpoints"; import { pickRequest } from "./src/lib/benchPick";
      const r = pickRequest({ benchmark: "gsm8k", percent: process.argv[1], minItems: "100", confident: false });
      if (!r.ok) throw new Error(r.problem); console.log(resolveEndpoint(RUNTIME_ENDPOINTS, "benchPick", r.request)!.path);' "$PCT")" || fail "desktop path builder"
    auth "$URL$UPATH" >"$W/ui.json"
    ui 'import { parsePick } from "./src/lib/benchPick"; import { readFileSync } from "node:fs";
      const a = parsePick(JSON.parse(readFileSync(process.argv[1], "utf8")));
      if (!a || !a.pick || a.pick.modelCid !== process.argv[2] || a.pick.items < 100) throw new Error(JSON.stringify(a));
      console.log(`desktop card: ${a.pick.name} shown with ${a.pick.percent} % on ${a.pick.items} questions (${a.pick.hardware})`);' "$W/ui.json" "$WANT" \
      || fail "desktop card answer: $(head -c 300 "$W/ui.json")"
  else
    echo "desktop card: skipped (claude-ui packages are not installed)"
  fi
fi
echo "PASS: nbs_runtime_pick_routes"
