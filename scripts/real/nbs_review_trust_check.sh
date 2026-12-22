#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_review_trust_check.sh
# Purpose: gate for NBS-37 (reviewer trust lists, plan section 8.7): with the real `nexus-bench` binary, three signed
#          import records and four reviewer keys (three trusted, one stranger), check that the client's own trust file
#          and quorums decide which imports count: one reviewer cannot approve or veto alone at quorum 2, rejection
#          wins, one reviewer counts once and with the newest list only, strangers' and tampered lists stop the run,
#          an unreachable quorum is an error, and the old single-key flags give the same answers as before.
# Usage: from the repository root: bash scripts/real/nbs_review_trust_check.sh   (well under a minute once built)
# Security: CWE-347/CWE-345/CWE-636 (signatures, one vote per key, fail closed: asserted), throw-away keys in an
#          owner-only mktemp folder (umask 077) removed on exit, set -euo pipefail. No network, no GPU.
# Dependencies: bash, python3, openssl >= 3 (signs the test lists independently of the Rust code), cargo.
# =============================================================================
set -euo pipefail
umask 077
cargo build -q -p nexus-bench
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
# A private copy: another build in a shared target folder cannot swap the binary during the run.
cp "${CARGO_TARGET_DIR:-$PWD/target}/debug/nexus-bench" "$W/nexus-bench"
mkdir "$W/rec" "$W/keys"

python3 -I - "$W" <<'PY'
import hashlib, json, pathlib, subprocess, sys

w = pathlib.Path(sys.argv[1])
binary = str(w / "nexus-bench")


def run(*args, ok=True):
    """Runs the binary (argument list, no shell); returns (stdout, stderr) and checks success or failure."""
    p = subprocess.run([binary, *map(str, args)], capture_output=True, text=True, timeout=30)
    assert (p.returncode == 0) == ok, (args, p.returncode, p.stdout, p.stderr)
    return p.stdout, p.stderr


# --- three signed import records of one model ---
digest = {}
for name, value in (("a", 700000), ("b", 710000), ("c", 720000)):
    rec = {"format": "nexus-bench-import-v1", "model_id": "gate/model", "source_benchmark": "GPQA Diamond",
           "benchmark": "gpqa-diamond", "benchmark_version": "unstated", "value_micro": value,
           "source": {"url": "https://example.org/card", "publisher": "Gate vendor", "title": "Gate card",
                      "published": "2026-12-01", "retrieved_at": "2026-12-21T09:00:00Z", "sha256": "cd" * 32,
                      "locator": "Table 1", "licence": "quote-with-citation"},
           "tier": "I2", "created_at": "2026-12-21T09:00:00Z"}
    (w / "in.json").write_text(json.dumps(rec))
    run("sign-import", w / "in.json", "--key-dir", w / "keys" / "importer", "--out", w / "rec" / f"{name}.json")
    digest[name] = hashlib.sha256((w / "rec" / f"{name}.json").read_bytes()).hexdigest()

# --- reviewer keys and lists, signed by openssl ---
pub = {}
for who in ("r1", "r2", "r3", "stranger"):
    pem = w / "keys" / f"{who}.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", pem], check=True, capture_output=True)
    der = subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"], check=True,
                         capture_output=True).stdout
    pub[who] = der[-32:].hex()  # RFC 8410: the raw key is the last 32 bytes


def review(name, who, at, ok="", bad=""):
    """Writes a list signed by `who`: records in `ok` approved, in `bad` rejected (wrong_value)."""
    body = {"approved": sorted(digest[x] for x in ok), "issued_at": at,
            "rejected": sorted(({"digest": digest[x], "reason": "wrong_value"} for x in bad),
                               key=lambda r: r["digest"]), "v": 1}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"))
    (w / "msg").write_bytes(b"NEXUS-BENCH-IMPORT-REVIEWS-V1\n" + text.encode())
    sig = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", w / "keys" / f"{who}.pem",
                          "-in", w / "msg"], check=True, capture_output=True).stdout
    path = w / f"{name}.json"
    path.write_text(json.dumps({"list": text, "sig": sig.hex()}))
    return path


def trust(approve, reject, who=("r1", "r2", "r3")):
    """Writes a trust file and returns its path."""
    path = w / "trust.json"
    path.write_text(json.dumps({"format": "nexus-bench-review-trust-v1", "approve_quorum": approve,
                                "reject_quorum": reject,
                                "reviewers": [{"key": pub[x], "name": x} for x in who]}))
    return path


def flags(lists, trust_file):
    return [x for l in lists for x in ("--reviews", l)] + ["--reviews-trust", trust_file]


def refused(*args):
    """Scores the records and returns {record: error} for the refused ones."""
    out = json.loads(run("score", w / "rec", "--rounds", "0", *args)[0])
    return {pathlib.Path(r["file"]).stem: r["error"] for r in out.get("refused", [])}


REJ, NOT = "rejected_in_review:wrong_value", "not_reviewed"
l1 = review("l1", "r1", 1000, ok="ab", bad="c")
l2 = review("l2", "r2", 1000, ok="a", bad="b")
l3 = review("l3", "r3", 1000, ok="b", bad="")
three = [l1, l2, l3]

# --- quorum rule ---
assert refused() == {}
assert refused(*flags(three, trust(2, 1))) == {"b": REJ, "c": REJ}
assert refused(*flags(three, trust(2, 2))) == {}, "one rejection is no veto at reject_quorum 2"
assert refused(*flags(three, trust(2, 2)), "--reviewed-only") == {"c": NOT}
assert refused(*flags(three, trust(3, 3)), "--reviewed-only") == {"a": NOT, "b": NOT, "c": NOT}
l3no = review("l3no", "r3", 1000, bad="b")
assert refused(*flags([l1, l2, l3no], trust(1, 2)), "--reviewed-only") == {"b": REJ, "c": NOT}, "rejection wins"
assert refused(*flags([l1, l2], trust(1, 2)), "--reviewed-only") == {"b": NOT, "c": NOT}, "a tie is no approval"
print("quorum: no reviewer approves or vetoes alone at quorum 2; rejection wins; a tie is not an approval")

# --- one reviewer, one vote, newest list ---
l1new = review("l1new", "r1", 2000, ok="a", bad="b")
for order in ([l1, l1new, l2], [l1new, l2, l1]):
    assert refused(*flags(order, trust(2, 2)), "--reviewed-only") == {"b": REJ, "c": NOT}
_, err = run("score", w / "rec", *flags([l1, l1new], trust(1, 2)), ok=False)
assert "reviews_quorum_unreachable" in err, err
_, err = run("score", w / "rec", "--rounds", "0", *flags([l1, l2], trust(1, 1)))
assert "warning: 1 trusted reviewer(s) have no list" in err, err
print("votes: two lists of one key are one vote, the newest wins in any order; missing reviewers are reported")

# --- strangers, tampering, bad configuration ---
ls = review("ls", "stranger", 9000, ok="abc")
bad = w / "tampered.json"
bad.write_text(l2.read_text().replace("wrong_value", "duplicate"))
link = w / "link.json"
link.symlink_to(l1)
for lists, quorums, want in (
    ([l1, l2, ls], (2, 1), "error: reviews_not_trusted_or_changed:3"),
    ([l1, bad, l3], (2, 1), "error: reviews_not_trusted_or_changed:2"),
    ([link], (1, 1), "error: reviews_not_a_file_or_too_big"),
    ([l1] * 65, (1, 1), "error: reviews_too_many_lists"),
):
    out, err = run("score", w / "rec", *flags(lists, trust(*quorums)), ok=False)
    assert err.strip() == want and out == "", (want, err)
for args, want in (((4, 1), "trust_quorum_unreachable"), ((1, 0), "trust_bad_quorum"),
                   ((1, 1, ("r1", "r1")), "trust_duplicate_key")):
    _, err = run("score", w / "rec", *flags([l1], trust(*args)), ok=False)
    assert err.strip() == f"error: {want}", (want, err)
t = trust(1, 1)
for args in (flags([l1], t) + ["--reviews-key", pub["r1"]], ["--reviews-trust", t], ["--reviewed-only"],
             flags([l1], t) + ["--reviews-trust", t]):
    assert "usage:" in run("score", w / "rec", *args, ok=False)[1], args
print("refusals: stranger, tampered, link, too many lists, bad quorums, repeated key, mixed flags")

# --- summary command ---
s = json.loads(run("reviews", l1, l2, l3, "--reviews-trust", trust(2, 1))[0])
assert (s["approved"], s["rejected"], s["undecided"]) == (1, 2, 0), s
assert [r["name"] for r in s["reviewers"]] == ["r1", "r2", "r3"], s

# --- old single-key flags ---
old = ["--reviews", l1, "--reviews-key", pub["r1"]]
assert refused(*old) == {"c": REJ}
assert refused("--reviews", l2, "--reviews-key", pub["r2"], "--reviewed-only") == {"b": REJ, "c": NOT}
o = json.loads(run("reviews", l1, "--reviews-key", pub["r1"])[0])
assert o == {"ok": True, "approved": 2, "rejected": 1, "issued_at": 1000}, o
assert run("reviews", l1, "--reviews-key", pub["r2"], ok=False)[1].strip() == "error: reviews_bad_signature"
assert run("reviews", bad, "--reviews-key", pub["r2"], ok=False)[1].strip() == "error: reviews_bad_signature"
# One trusted key with both quorums at 1 behaves like the single-key flags.
one = flags([l1], trust(1, 1, ("r1",)))
for extra in ([], ["--reviewed-only"]):
    assert run("score", w / "rec", *old, *extra) == run("score", w / "rec", *one, *extra)
print("old flags: same answers; one trusted key at quorum 1 equals them byte for byte")
PY
echo "PASS: nbs_review_trust_check"
