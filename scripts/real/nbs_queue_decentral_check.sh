#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_queue_decentral_check.sh
# Purpose: gate for NBS-32/33 (decentralized benchmark queue, plan section 8.7): with the real `nexus-bench` binary
#          and four separate signing keys (a submitter, two witnesses, two providers), sign a job, witnesses and
#          claims; check that the queue order needs two witnesses other than the submitter, that every peer computes
#          the same claim winner from the same files (and the lowest rendezvous rank wins), that the primary's node is
#          excluded from the verify role, that a tampered record is refused and skipped, and that a
#          verify claim needs a winning signed draw.
# Usage: from the repository root: bash scripts/real/nbs_queue_decentral_check.sh
# Security: CWE-347/CWE-345 (signatures and pure rules asserted), owner-only temp files (umask 077), the mktemp
#          folder is removed on exit, set -euo pipefail. No network.
# Dependencies: bash, python3, cargo (target/debug/nexus-bench).
# =============================================================================
set -euo pipefail
umask 077
cargo build -q -p nexus-bench
B="$PWD/target/debug/nexus-bench"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/rec" "$W/tamper"
CID=bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku

# A job signed by the submitter.
cat > "$W/job.json" <<EOF
{"format":"nexus-bench-job-v1","model_cid":"$CID","pack_cid":"$CID","benchmark":"gsm8k","tier":"quick",
 "shards":2,"needs":{"disk_mb":2000,"ram_mb":4000,"vram_mb":0,"modality":"text"},"verify_permille":200,
 "posted_at":"2026-12-22T08:00:00Z"}
EOF
JOB=$("$B" queue sign-job "$W/job.json" --key-dir "$W/k-sub" --out "$W/rec/job.json" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["cid"])')
echo "job id $JOB"

# Witnesses: the submitter (ignored), then two independent peers.
wit() { printf '{"format":"nexus-bench-witness-v1","job_cid":"%s","seen_at":"%s"}' "$JOB" "$2" > "$W/w.json"
        "$B" queue sign-witness "$W/w.json" --key-dir "$W/k-$1" --out "$W/rec/w-$1.json" >/dev/null; }
wit sub 2026-12-22T07:00:00Z
wit w1 2026-12-22T08:00:03Z
python3 -I - "$B" "$W/rec" <<'PY'
import json, subprocess, sys
o = json.loads(subprocess.check_output([sys.argv[1], "queue", "order", sys.argv[2], "--witnesses", "2"]))
assert o["queue"] == [] and o["waiting_for_witnesses"] == 1, o
print("order: one independent witness is not enough (the submitter does not count)")
PY
wit w2 2026-12-22T08:00:07Z
python3 -I - "$B" "$W/rec" "$JOB" <<'PY'
import json, subprocess, sys
o = json.loads(subprocess.check_output([sys.argv[1], "queue", "order", sys.argv[2], "--witnesses", "2"]))
assert len(o["queue"]) == 1 and o["queue"][0]["job"] == sys.argv[3] and o["queue"][0]["order_at"] == 1797926407, o
print("order: placed at the second witness time 08:00:07Z")
PY

# CID that stands for the published primary result in the verify claims.
RESULT=$CID
# Two providers claim shard 0; every peer computes the same winner.
for p in p1 p2; do
  # Learn the provider's public key by signing a throwaway witness with its key folder.
  printf '{"format":"nexus-bench-witness-v1","job_cid":"%s","seen_at":"2026-12-22T08:01:00Z"}' "$JOB" > "$W/t.json"
  KEY=$("$B" queue sign-witness "$W/t.json" --key-dir "$W/k-$p" --out "$W/t-$p.json" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["key"])')
  D=$("$B" queue draw --result-cid "$RESULT" --permille 1000 --key-dir "$W/k-$p")
  TICKET=$(python3 -I -c 'import json,sys;print(json.loads(sys.argv[1])["ticket"])' "$D")
  for role in primary verify; do
    EXTRA=""
    if [ "$role" = verify ]; then EXTRA=",\"result_cid\":\"$RESULT\",\"ticket\":\"$TICKET\""; fi
    printf '{"format":"nexus-bench-claim-v1","job_cid":"%s","shard":0,"role":"%s","node_key":"%s","claimed_at":"2026-12-22T08:05:00Z","expires_at":"2026-12-22T08:35:00Z"%s}' "$JOB" "$role" "$KEY" "$EXTRA" > "$W/c.json"
    "$B" queue sign-claim "$W/c.json" --key-dir "$W/k-$p" --out "$W/rec/c-$p-$role.json" >/dev/null
  done
done
python3 -I - "$B" "$W/rec" "$JOB" "$RESULT" <<'PY'
import hashlib, json, subprocess, sys
b, rec, job, result = sys.argv[1:5]
def win(*extra):
    return json.loads(subprocess.check_output([b, "queue", "winner", rec, "--job", job, "--shard", "0",
                                               "--now", "2026-12-22T08:10:00Z", *extra]))
w = win()
keys = [json.load(open(f"{rec}/c-{p}-primary.json"))["node_key"] for p in ("p1", "p2")]
rank = lambda k, role: hashlib.sha256(f"NEXUS-BENCH-RANK-V1\n{job}\n0\n{role}\n{k}".encode()).hexdigest()
best = min(keys, key=lambda k: rank(k, "primary"))
assert w["winner"] == best and w["rank"] == rank(best, "primary"), w
assert win() == w, "same files, same winner"
v = win("--role", "verify", "--exclude", best, "--result-cid", result, "--permille", "1000")
assert v["winner"] != best and v["winner"] in keys, v
# A key typed in upper case is still excluded (records carry lower-case hex; CWE-178).
assert win("--role", "verify", "--exclude", best.upper(), "--result-cid", result, "--permille", "1000") == v
assert win("--role", "verify", "--result-cid", result, "--permille", "0")["winner"] is None, "no winning draw"
other = next(k for k in keys if k != best)
assert win("--admitted", other)["winner"] == other, "only admitted keys compete"
late = json.loads(subprocess.check_output([b, "queue", "winner", rec, "--job", job, "--shard", "0",
                                           "--now", "2026-12-22T08:40:00Z"]))
assert late["winner"] is None, "expired claims never win"
print("winner: lowest rendezvous rank, recomputed in Python; verify role excludes the primary; expiry honoured")
PY

# A tampered claim is refused by verify and skipped by the rules.
sed 's/"shard":0/"shard":1/' "$W/rec/c-p1-primary.json" > "$W/tamper/c.json"
if "$B" queue verify "$W/tamper/c.json" >/dev/null 2>&1; then echo "FAIL: tampered claim verified"; exit 1; fi
cp "$W/tamper/c.json" "$W/rec/zz-tampered.json"
python3 -I - "$B" "$W/rec" "$JOB" <<'PY'
import json, subprocess, sys
o = json.loads(subprocess.check_output([sys.argv[1], "queue", "winner", sys.argv[2], "--job", sys.argv[3],
                                        "--shard", "1", "--now", "2026-12-22T08:10:00Z"]))
assert o["winner"] is None and o["skipped_unverified"] == 1, o
print("tamper: refused by verify, skipped by the rules")
PY

# A verification draw is the verifier's own signature: repeatable, checkable, different for each key.
python3 -I - "$B" "$RESULT" "$W" <<'PY'
import hashlib, json, subprocess, sys
b, cid, w = sys.argv[1:4]
seen = set()
for who in ("p1", "p2"):
    for permille in (0, 200, 500, 1000):
        cmd = [b, "queue", "draw", "--result-cid", cid, "--permille", str(permille), "--key-dir", f"{w}/k-{who}"]
        o = json.loads(subprocess.check_output(cmd))
        assert o == json.loads(subprocess.check_output(cmd)), "repeatable"
        d = hashlib.sha256(bytes.fromhex(o["ticket"])).digest()
        assert o["wins"] == (((d[0] << 8) | d[1]) * 1000 < permille * 65536), o
        seen.add(o["ticket"])
assert len(seen) == 2, "each key has its own draw"
print("draw: matches the published formula, one draw per key")
PY
echo "PASS: nbs_queue_decentral_check"
