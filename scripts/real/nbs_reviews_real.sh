#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_reviews_real.sh
# Purpose: gate for NBS-23 (import review queue): real signed import records (from nbs_import_real.sh) go into the
#          master's real review queue (nexus-p2p-private master/registry BenchReviews class), one is approved and one
#          rejected, the real master server (dist/registry/src/main.js, loopback) serves the signed list on
#          GET /v1/bench/import-reviews, and `nexus-bench score` with --reviews drops the rejected import and, with
#          --reviewed-only, every unreviewed one. Also checks that a wrong key and a tampered list stop the run.
# Usage: from the repository root: NBS_RECORDS_DIR=<dir of import records> NBS_PRIVATE_DIR=<nexus-p2p-private>
#        bash scripts/real/nbs_reviews_real.sh   (the registry must be built: npm run build in master/registry)
# Security: CWE-347 (signature checked by a pinned key, refusals asserted), CWE-636 (fails closed), CWE-918 (the
#          master listens on 127.0.0.1 only), owner-only temp files (umask 077), mktemp folder and the server this
#          script started are removed on exit, set -euo pipefail.
# Dependencies: bash, python3, node >= 20, curl, cargo (target/debug/nexus-bench).
# =============================================================================
set -euo pipefail
umask 077
REC="${NBS_RECORDS_DIR:?set NBS_RECORDS_DIR to a folder of nexus-bench import records}"
PRIV="${NBS_PRIVATE_DIR:?set NBS_PRIVATE_DIR to a nexus-p2p-private checkout}"
REG="$PRIV/master/registry"
test -f "$REG/dist/registry/src/main.js" || { echo "build the registry first (npm run build)"; exit 1; }
cargo build -q -p nexus-bench
B="$PWD/target/debug/nexus-bench"
W="$(mktemp -d)"; PID=""
trap 'if [ -n "$PID" ]; then kill "$PID" 2>/dev/null || true; fi; rm -rf "$W"' EXIT

# Three records of one model with at least three imports.
mkdir "$W/set"
python3 -I - "$REC" "$W/set" <<'PY'
import json, os, shutil, sys
src, dst = sys.argv[1], sys.argv[2]
by = {}
for n in sorted(os.listdir(src)):
    if n.endswith(".json"):
        d = json.load(open(os.path.join(src, n)))
        if d.get("format") == "nexus-bench-import-v1":
            by.setdefault(d["model_id"], []).append(n)
model = sorted(m for m, v in by.items() if len(v) >= 3)[0]
for i, n in enumerate(by[model][:3]):
    shutil.copy(os.path.join(src, n), os.path.join(dst, f"r{i}.json"))
print("model", model, "records", by[model][:3])
PY

# Master key (64 hex seed, owner-only) and the queue, filled through the real BenchReviews class.
python3 -I -c 'import secrets; print(secrets.token_hex(32))' > "$W/hub.key"
printf '{"cids":[],"publishers":[]}' > "$W/rev.json"
node --input-type=module - "$REG" "$W" <<'JS'
const [reg, w] = process.argv.slice(2);
const { readFileSync } = await import("node:fs");
const { GatewayKey } = await import(`${reg}/dist/protocol/src/index.js`);
const { BenchReviews } = await import(`${reg}/dist/registry/src/bench_reviews.js`);
const { createHash } = await import("node:crypto");
const key = new GatewayKey(Buffer.from(readFileSync(`${w}/hub.key`, "utf8").trim(), "hex"));
const q = new BenchReviews(`${w}/queue.json`, key);
const recs = [0, 1, 2].map((i) => readFileSync(`${w}/set/r${i}.json`, "utf8"));
for (const r of recs) { const s = q.submit(r, "gate"); if (typeof s === "string") throw new Error("submit refused: " + s); }
const d = (t) => createHash("sha256").update(t).digest("hex");
q.decide(d(recs[0]), "approve", "ok", "gate");
q.decide(d(recs[1]), "reject", "wrong_config", "gate");
console.log("queue: approved r0, rejected r1, r2 open; master public key", key.publicKey.toString("hex"));
JS
PK="$(node --input-type=module -e "const {GatewayKey}=await import('$REG/dist/protocol/src/index.js');import('node:fs').then(f=>console.log(new GatewayKey(Buffer.from(f.readFileSync('$W/hub.key','utf8').trim(),'hex')).publicKey.toString('hex')))")"

# The real master, loopback only, serves the signed list.
PORT=$((20000 + RANDOM % 20000))
( cd "$REG" && DIRECTORY_LISTEN="127.0.0.1:$PORT" MASTER_HUB_AUTHORITY=on MASTER_HUB_AUTHORITY_KEY_FILE="$W/hub.key" \
  MASTER_HUB_REVOCATIONS_FILE="$W/rev.json" MASTER_BENCH_REVIEWS=on MASTER_BENCH_REVIEWS_FILE="$W/queue.json" \
  exec node dist/registry/src/main.js > "$W/master.log" 2>&1 ) &
PID=$!
for _ in $(seq 1 50); do curl -fsS "http://127.0.0.1:$PORT/v1/bench/import-reviews" -o "$W/reviews.json" 2>/dev/null && break; sleep 0.2; done
test -s "$W/reviews.json" || { echo "master did not serve the list"; cat "$W/master.log"; exit 1; }
"$B" reviews "$W/reviews.json" --reviews-key "$PK"

count() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(len(d.get("refused", [])), ",".join(sorted(r["error"] for r in d.get("refused", []))))'; }
echo "plain:          $("$B" score "$W/set" | count)"
WITH="$("$B" score "$W/set" --reviews "$W/reviews.json" --reviews-key "$PK" | count)"; echo "reviews:        $WITH"
ONLY="$("$B" score "$W/set" --reviews "$W/reviews.json" --reviews-key "$PK" --reviewed-only | count)"; echo "reviewed-only:  $ONLY"
test "$WITH" = "1 rejected_in_review:wrong_config" || { echo "FAIL: rejected import not dropped"; exit 1; }
test "$ONLY" = "2 not_reviewed,rejected_in_review:wrong_config" || { echo "FAIL: unreviewed import not dropped"; exit 1; }

expect_fail() { local want="$1"; shift; if out="$("$@" 2>&1)"; then echo "accepted: $*"; exit 1; fi
  grep -q "$want" <<<"$out" || { echo "wrong refusal ($out), wanted $want"; exit 1; }; echo "refused as expected: $want"; }
expect_fail reviews_bad_signature "$B" score "$W/set" --reviews "$W/reviews.json" --reviews-key "$(printf '0%.0s' $(seq 1 63))1"
sed 's/wrong_config/duplicate/' "$W/reviews.json" > "$W/tampered.json"
expect_fail reviews_bad_signature "$B" score "$W/set" --reviews "$W/tampered.json" --reviews-key "$PK"
echo "PASS nbs_reviews_real"
