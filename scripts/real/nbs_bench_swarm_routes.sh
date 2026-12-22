#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_bench_swarm_routes.sh
# Purpose: real check of NBS-34 in the built runtime (docs/features/benchmark-record-swarm.md): one `nexus-runtime
#          serve` with the swarm, `share_community` and `share_bench` on. It checks that the benchmark record routes
#          need the management token, accept a record signed by `nexus-bench`, list and return it byte for byte,
#          refuse an altered one, stop when the switch goes off and still hold the record after it goes on again.
#          Records travelling between computers are covered by crates/nexus-runtime/tests/bench_swarm_lab.rs: the
#          real runtime refuses loopback peers, so two runtimes on one machine can't meet.
# Inputs (environment): NEXUS_RUNTIME_BIN, NEXUS_BENCH_BIN (built programs).
# Privileges: normal user. Network: loopback HTTP; the swarm socket opens but no STUN or rendezvous server is set.
# Security: throw-away token and keys from a CSPRNG in an owner-only temporary folder removed on exit; the token is
#          never printed (CWE-532); set -euo pipefail.
# Exit codes: 0 pass; anything else = the check named in the last line failed.
# Dependencies: bash, curl, python3, openssl.
# =============================================================================
set -euo pipefail
: "${NEXUS_RUNTIME_BIN:?}" "${NEXUS_BENCH_BIN:?}"
umask 077
W="$(mktemp -d)"; PID=""
cleanup() { [[ -n "$PID" ]] && kill "$PID" 2>/dev/null || true; wait 2>/dev/null || true; rm -rf -- "$W"; }
trap cleanup EXIT
fail() { echo "FAILED: $1"; tail -n 20 "$W/rt.log" 2>/dev/null || true; exit 1; }
mkdir "$W/home" "$W/state" "$W/models"
# SECURITY: own HOME and settings file, so the person's real swarm settings are never read or changed.
export HOME="$W/home" NEXUS_SWARM_SETTINGS="$W/state/swarm.json"
RT="$NEXUS_RUNTIME_BIN"; B="$NEXUS_BENCH_BIN"
"$RT" swarm enable --accept >/dev/null
"$RT" swarm set share_community on >/dev/null
"$RT" swarm set share_bench on >/dev/null
# No outside servers and no LAN listening: this check stays on the machine.
python3 -I - "$NEXUS_SWARM_SETTINGS" <<'PY'
import json, sys
s = json.load(open(sys.argv[1])); s["stun_servers"] = []; s["lan_listen"] = False
assert s["share_bench"] and s["share_community"] and s["bench_known_keys"] == []
json.dump(s, open(sys.argv[1], "w"))
PY
PORT=$((20000 + RANDOM % 20000)); URL="http://127.0.0.1:$PORT"
TOKEN="$(openssl rand -hex 24)"
NEXUS_MANAGEMENT_TOKEN="$TOKEN" "$RT" serve --models-dir "$W/models" --port "$PORT" >"$W/rt.log" 2>&1 & PID=$!
call() { curl -sS --noproxy '*' -m 20 "$@"; }
auth() { call -H "Authorization: Bearer $TOKEN" "$@"; }
for _ in $(seq 100); do call -f "$URL/health" >/dev/null 2>&1 && break; sleep 0.3; done
call -f "$URL/health" >/dev/null || fail "the runtime did not start"
running() { auth "$URL/v1/nexus/swarm/bench/status" | grep -q "\"running\":$1"; }
for _ in $(seq 60); do running true && break; sleep 0.5; done
running true || fail "benchmark sharing did not start: $(auth "$URL/v1/nexus/swarm/bench/status")"
echo "sharing runs with the three switches on"
for path in status records "record?cid=x"; do
  code="$(call -o /dev/null -w '%{http_code}' "$URL/v1/nexus/swarm/bench/$path")"
  [[ "$code" == 401 || "$code" == 403 ]] || fail "$path answered $code without the token"
done
code="$(call -o /dev/null -w '%{http_code}' -X POST --data-binary '{}' "$URL/v1/nexus/swarm/bench/records")"
[[ "$code" == 401 || "$code" == 403 ]] || fail "POST answered $code without the token"
echo "all four routes refuse a caller without the management token"
CID=bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku
printf '{"format":"nexus-bench-job-v1","model_cid":"%s","pack_cid":"%s","benchmark":"gsm8k","tier":"quick","shards":1,"needs":{"disk_mb":2000,"ram_mb":4000,"vram_mb":0,"modality":"text"},"verify_permille":200,"posted_at":"%s"}' \
  "$CID" "$CID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$W/job.json"
JOB="$("$B" queue sign-job "$W/job.json" --key-dir "$W/keys" --out "$W/job.signed.json" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["cid"])')"
post() { auth -w '\n%{http_code}' --data-binary "@$1" "$URL/v1/nexus/swarm/bench/records"; }
R="$(post "$W/job.signed.json")"; [[ "$R" == *"\"cid\":\"$JOB\""*'"new":true'*200 ]] || fail "first add: $R"
R="$(post "$W/job.signed.json")"; [[ "$R" == *'"new":false'*200 ]] || fail "second add: $R"
auth "$URL/v1/nexus/swarm/bench/records?kind=job" >"$W/list.json"
python3 -I - "$W/list.json" "$JOB" <<'PY' || fail "list"
import json, sys
v = json.load(open(sys.argv[1])); r = v["records"]
assert len(r) == 1 and r[0]["cid"] == sys.argv[2] and r[0]["kind"] == "job" and len(r[0]["signer"]) == 64, v
assert len(v["epoch"]) == 16 and v["next"] == 1, v
PY
auth -o "$W/back.json" "$URL/v1/nexus/swarm/bench/record?cid=$JOB"
cmp -s "$W/job.signed.json" "$W/back.json" || fail "the record came back changed"
echo "a signed job is kept once, listed, and returned byte for byte ($JOB)"
# One changed digit in the signed text: same shape, wrong signature.
sed 's/"shards":1/"shards":2/' "$W/job.signed.json" >"$W/altered.json"
R="$(post "$W/altered.json")"; [[ "$R" == *bad_signature*422 ]] || fail "altered record: $R"
R="$(auth -w '\n%{http_code}' --data-binary 'hello' "$URL/v1/nexus/swarm/bench/records")"; [[ "$R" == *422 ]] || fail "not a record: $R"
R="$(auth -w '\n%{http_code}' "$URL/v1/nexus/swarm/bench/records?limit=0")"; [[ "$R" == *422 ]] || fail "limit 0: $R"
R="$(auth -w '\n%{http_code}' "$URL/v1/nexus/swarm/bench/record?cid=$CID")"; [[ "$R" == *404 ]] || fail "unknown id: $R"
echo "an altered record, other bytes, a bad limit and an unknown id are refused"
set_switch() { auth -H 'Content-Type: application/json' -d "{\"share_bench\": $1}" "$URL/v1/nexus/swarm/settings" >/dev/null; }
set_switch false
for _ in $(seq 60); do running false && break; sleep 0.5; done
running false || fail "sharing still runs with the switch off"
R="$(post "$W/job.signed.json")"; [[ "$R" == *409 ]] || fail "add with the switch off: $R"
set_switch true
for _ in $(seq 60); do running true && break; sleep 0.5; done
auth "$URL/v1/nexus/swarm/bench/status" | grep -q '"records":1' || fail "the record did not survive the switch"
echo "switch off: nothing served or accepted; switch on again: the record is still there, verified again"
echo "benchmark record routes in the real runtime: PASS"
