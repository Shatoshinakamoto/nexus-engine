#!/usr/bin/env bash
# CSH-28 gate: the signed records of a real lesson and of a real benchmark run travel with the adapter they are about,
# and another computer reads them (docs/features/community-sharing-hub.md, section 4h; docs/commands/csh-proof-check.md).
# Security references: CWE-22, CWE-200, CWE-306, CWE-345, CWE-347, CWE-494, NIST AU-10, SI-7.
#
# Usage: csh_proof_check.sh NEXUS_RUNTIME_BIN NEXUS_SHARE_BIN NEXUS_BIN NEXUS_DISTIL_BIN NEXUS_BENCH_BIN MODEL.gguf LESSON_DIR
#
#   NEXUS_BIN    the terminal program (`cargo build -p claude-rust-core --bin nexus`, inside claude-rust/).
#   MODEL.gguf   the model that learned in the lesson (the student).
#   LESSON_DIR   what was measured before this run; nothing in it is made up (step 9 alone makes one result up):
#     adapter.nxu   the adapter of the lesson             (`nexus-runtime distil --out`)
#     run.json      the report of the lesson              (`nexus-runtime distil --report`)
#     again.json    the report of the same lesson, done a second time with the same settings
#     models.json   the model list for `nexus-distil plan`
#     scores/       the signed benchmark results of teacher and student that the plan rests on
#     bench.json    the unsigned benchmark result of the adapter (`nbs_adapters.py run --model-cid <id of adapter.nxu>`,
#                   asked while the model answered with this adapter)
# All of it is only read. The keys that sign are made for the run: a trainer, a second person who measured again, a
# benchmark tester and a publisher.
#
# What it does, all in a private temp folder and on loopback port 18439 with a token made up for the run:
#   1. signs the plan, the result, the check of the second person and the benchmark result, each with its own key;
#   2. packs them with the adapter; `verify` and `install` check every record again;
#   3. on the other computer: the listing says how many records there are, the search finds it by them, and after the
#      install `nexus share proof` shows exactly the numbers of the real reports and whose key signed them;
#   4. uses the adapter with the model it was made for: the records do not get in the way;
#   5. a check by the trainer's own key and by the publisher's key is shown as one that does not count;
#   6. a computer that asks for post-quantum signatures counts only the records that have one;
#   7. refuses to pack: results of another model, a changed number, an unsigned result, a dropped lesson, a private path
#      in a record, a note among the records, the same record twice, a check without its training result;
#   8. notices a record that was changed after the install, and answers nobody without the token;
#   9. CSH-31: with record sharing on, the real benchmark result (30 questions) is held but not shown as a score by
#      hardware; a second result over 1,319 questions, MADE UP here and signed by another throwaway key, is shown.
# Exit code 0 and a last line `PASS`: pass. The first failed check prints `FAIL <check>: <answer>` and exits 1.
set -euo pipefail

BIN="$1" SHARE="$2" NEXUS="$3" DISTIL="$4" BENCH="$5" MODEL="$6" LESSON="$7"
W="$(mktemp -d)"
export HOME="$W/home" XDG_CONFIG_HOME="$W/home/.config"
mkdir -p "$HOME" "$W/models" "$W/no-apps" "$W/src/evidence" "$W/settings"
# The person's own Ollama, LM Studio and library models are none of this run's business, and no other computer is.
export OLLAMA_MODELS="$W/no-apps" LMSTUDIO_MODELS="$W/no-apps" NEXUS_LIBRARY_DIR="$W/no-apps" NEXUS_SWARM_NETWORK=0
# The community folder of this run, and no reserve of free disk space: the run deletes what it writes.
export NEXUS_SWARM_SETTINGS="$W/settings/swarm.json" NEXUS_GROWTH_MIN_FREE_GIB=0
SHARED="$W/settings/swarm/share"
# SECURITY: a random token for this run only; never printed. The terminal program reads it from the environment.
NEXUS_MANAGEMENT_TOKEN="$(python3 -I -c 'import secrets;print(secrets.token_hex(32))')"
export NEXUS_MANAGEMENT_TOKEN NEXUS_API_KEY="$NEXUS_MANAGEMENT_TOKEN"
P=""
trap '[ -n "$P" ] && kill "$P" 2>/dev/null || true; rm -rf "$W"' EXIT
PORT=18439
U="http://127.0.0.1:$PORT"

# A failed check ends the run and shows the end of the runtime's log.
fail() { printf 'FAIL %s\n' "$1"; if [ -f "$W/log" ]; then echo "--- the runtime's log"; tail -5 "$W/log"; fi; exit 1; }
want() { local n="$1" pat="$2" out="$3"; if grep -qE "$pat" <<< "$out"; then echo "ok $n"; else fail "$n: $out"; fi; }
same() { if [ "$2" = "$3" ]; then echo "ok $1"; else fail "$1"$'\n--- expected\n'"$2"$'\n--- got\n'"$3"; fi; }
# field EXPR JSON: prints a Python expression over the parsed answer `d`.
field() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1" <<< "$2"; }
# file_field EXPR FILE: the same for a file.
file_field() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[2])); print(eval(sys.argv[1]))' "$1" "$2"; }
A=(-H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN")
proof() { curl -s -w '\n%{http_code}' "${A[@]}" "$U/v1/nexus/swarm/share/proof?cid=$1"; }
hub() { "$NEXUS" share "$@" --runtime "$U"; }
start() { # start [NAME=value]: extra environment of the runtime
  env "$@" "$BIN" serve --models-dir "$W/models" --port "$PORT" >> "$W/log" 2>&1 & P=$!
  for _ in $(seq 120); do curl -s -o /dev/null "$U/health" && return; sleep 0.5; done
  fail "the runtime did not start"
}
stop() { kill "$P"; wait "$P" 2>/dev/null || true; P=""; }

# --- 1. Four keys sign what was measured ----------------------------------------------------------------------------
PLAN="$(field 'd["plan_cid"]' "$("$DISTIL" plan "$LESSON/scores" --models "$LESSON/models.json" --ledger "$W/ledger" --key-dir "$W/k/trainer" --pq)")"
RUN="$(field 'd["result_cid"]' "$("$DISTIL" result --plan "$PLAN" --run "$LESSON/run.json" --ledger "$W/ledger" --key-dir "$W/k/trainer" --pq)")"
"$DISTIL" export --ledger "$W/ledger" --out-dir "$W/from-trainer" > /dev/null
# The second person takes over the trainer's two records and adds the check. Their key has no post-quantum half.
"$DISTIL" import "$W"/from-trainer/*.json --ledger "$W/ledger-2" > /dev/null
CHECK="$(field 'd["check_cid"]' "$("$DISTIL" check --result "$RUN" --run "$LESSON/again.json" --ledger "$W/ledger-2" --key-dir "$W/k/checker")")"
"$DISTIL" export --ledger "$W/ledger-2" --out-dir "$W/src/evidence" > /dev/null
TESTER="$(field 'd["key"]' "$("$BENCH" sign-result "$LESSON/bench.json" --key-dir "$W/k/tester" --out "$W/src/evidence/score.json" --pq)")"
SHOWN="$("$DISTIL" show --ledger "$W/ledger-2")"
TRAINER="$(field "next(r['signer'] for r in d['records'] if r['cid'] == '$RUN')" "$SHOWN")"
CHECKER="$(field "next(r['signer'] for r in d['records'] if r['cid'] == '$CHECK')" "$SHOWN")"
same "three people signed four records" 3 "$(printf '%s\n' "$TRAINER" "$CHECKER" "$TESTER" | sort -u | wc -l)"
cp -- "$LESSON/adapter.nxu" "$W/src/adapter.nxu"
printf '# A lesson in sums\n\nPacked by a gate.\n' > "$W/src/README.md"

# --- 2. Pack, verify, install ----------------------------------------------------------------------------------------
# pack SRC NAME [more options]: the package goes to $W/pkg/NAME.
pack() {
  local src="$1" name="$2"; shift 2
  "$SHARE" pack "$src" --out "$W/pkg/$name" --kind lora --name "$name" --version 1.0.0 --title "Gate $name" \
    --summary "Made by a gate." --licence Apache-2.0 --key-dir "$W/k/publisher" --pq "$@"
}
install() { # install NAME -> prints the address; the same code as a fetch from peers writes the installed copy
  local cid
  mkdir -p "$SHARED/installed"
  cid="$("$SHARE" install "$W/pkg/$1" --to "$SHARED/new" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["manifest_cid"])')"
  mv "$SHARED/new" "$SHARED/installed/$cid"
  echo "$cid"
}
mkdir -p "$W/pkg" "$W/plain"
want "the review says how many records go with the adapter" "^4$" "$(field 'd["proofs"]' "$(pack "$W/src" sums --dry-run)")"
pack "$W/src" sums > /dev/null
want "every record passes on arrival" "^4$" "$(field 'd["proofs"]' "$("$SHARE" verify "$W/pkg/sums" --require-pq)")"
cp -- "$LESSON/adapter.nxu" "$W/plain/adapter.nxu"
pack "$W/plain" silent > /dev/null

# --- 3. The other computer -------------------------------------------------------------------------------------------
start
list_it() { # Adds a listing to the local search, as a hub or a peer would.
  python3 -I -c 'import json,sys; print(json.dumps({"manifest": open(sys.argv[1]).read()}))' "$W/pkg/$1/manifest.json" > "$W/listing.json"
  want "listed $1" '^200$' "$(curl -s -o /dev/null -w '%{http_code}' -X POST "${A[@]}" -H 'Content-Type: application/json' -d "@$W/listing.json" "$U/v1/nexus/swarm/share/list")"
}
list_it sums; list_it silent
FOUND="$(curl -s "${A[@]}" "$U/v1/nexus/swarm/share/search?with_proof=true")"
want "the search finds only the one with records" "^\[\('sums', 4\)\]$" "$(field '[(i["name"], i["proofs"]) for i in d["listings"]]' "$FOUND")"
CID="$(field 'd["listings"][0]["cid"]' "$FOUND")"
want "before the download only their number is known" "^\(4, False, \[\], \[\]\)$" "$(field '(d["listed"], d["read"], d["scores"], d["trainings"])' "$(hub proof "$CID")")"
same "the installed item has the listed address" "$CID" "$(install sums)"
R="$(hub proof "$CID")"
want "every record counts" "^\(4, True, \[\]\)$" "$(field '(d["listed"], d["read"], d["not_counted"])' "$R")"
# The numbers on the other computer are those of the reports, not somebody's words about them.
same "the training shows the numbers of the real report" \
  "$(file_field '[d["loss_before_micro"], d["loss_after_micro"], d["train_rows"], d["heldout_rows"], d["overlap_checked"], True]' "$LESSON/run.json")" \
  "$(field '[d["trainings"][0][k] for k in ("loss_before_micro", "loss_after_micro", "train_rows", "heldout_rows", "overlap_checked", "base_checked")]' "$R")"
same "the second measurement shows its own numbers" \
  "$(file_field '[True, d["loss_before_micro"], d["loss_after_micro"]]' "$LESSON/again.json")" \
  "$(field '[d["trainings"][0]["checks"][0][k] for k in ("agrees", "loss_before_micro", "loss_after_micro")]' "$R")"
same "the score is the measured one" \
  "$(file_field '[d["benchmark"], d["value_micro"], d["ci_low_micro"], d["ci_high_micro"], d["n_items"]]' "$LESSON/bench.json")" \
  "$(field '[d["scores"][0][k] for k in ("benchmark", "value_micro", "low_micro", "high_micro", "items")]' "$R")"
same "both are about the adapter" "['adapter.nxu', 'adapter.nxu']" "$(field '[d["scores"][0]["about"], d["trainings"][0]["about"]]' "$R")"
same "teacher and student come from the signed plan" \
  "$(python3 -I -c 'import json,sys; print(sorted(m["name"] for m in json.load(open(sys.argv[1]))))' "$LESSON/models.json")" \
  "$(field 'sorted(d["trainings"][0][k]["name"] for k in ("teacher", "student"))' "$R")"
same "each number names the key that signed it" "$TRAINER $CHECKER $TESTER" \
  "$(field '" ".join(x["signer"]["key"] for x in (d["trainings"][0], d["trainings"][0]["checks"][0], d["scores"][0]))' "$R")"
want "one other key agrees, and it is a stranger's" "^\(1, 0, 0\)$" "$(field '(lambda t: (t["agree"], t["agree_known"], t["disagree"]))(d["trainings"][0])' "$R")"
printf '{"bench_known_keys": ["%s"]}\n' "$CHECKER" > "$W/settings/swarm.json"
want "with the key on the person's list it is known" "^\(1, 1, True\)$" "$(field '(lambda t: (t["agree"], t["agree_known"], t["checks"][0]["signer"]["known"]))(d["trainings"][0])' "$(hub proof "$CID")")"
python3 -I -c 'import json,sys
d = json.load(sys.stdin); t, s = d["trainings"][0], d["scores"][0]
print("on the other computer: loss %.4f before, %.4f after on %d unseen examples; again %.4f and %.4f; %s %.1f percent on %d questions" % (
    t["loss_before_micro"] / 1e6, t["loss_after_micro"] / 1e6, t["heldout_rows"], t["checks"][0]["loss_before_micro"] / 1e6,
    t["checks"][0]["loss_after_micro"] / 1e6, s["title"], s["value_micro"] / 1e4, s["items"]))' <<< "$R"

# --- 4. The adapter still works ---------------------------------------------------------------------------------------
ln "$MODEL" "$W/models/student.gguf" 2>/dev/null || cp -- "$MODEL" "$W/models/student.gguf"
want "the adapter with its records is used like any other" "^\('student', 'applied'\)$|^\('student', 'next_load'\)$" "$(field '(d["model"], d["state"])' "$(hub use "$CID" --model student.gguf)")"
want "the list of items says how many records it has" "^\[4\]$" "$(field '[i["proofs"] for i in d["items"]]' "$(hub installed)")"
hub stop "$CID" --model student > /dev/null

# --- 5. Nobody confirms their own work ----------------------------------------------------------------------------------
# The trainer signs a check of their own result, and so does the publisher (the same key as the package, SPKI for SPKI).
mkdir -p "$W/own/evidence" "$W/k/publisher-again"
"$DISTIL" check --result "$RUN" --run "$LESSON/again.json" --ledger "$W/ledger" --key-dir "$W/k/trainer" > /dev/null
cp -p -- "$W/k/publisher/share-ed25519.pk8" "$W/k/publisher-again/distil-ed25519.pk8"
chmod 700 "$W/k/publisher-again"
"$DISTIL" import "$W"/from-trainer/*.json --ledger "$W/ledger-3" > /dev/null
"$DISTIL" check --result "$RUN" --run "$LESSON/again.json" --ledger "$W/ledger-3" --key-dir "$W/k/publisher-again" > /dev/null
for l in ledger ledger-3; do "$DISTIL" export --ledger "$W/$l" --out-dir "$W/own/evidence" > /dev/null; done
cp -- "$LESSON/adapter.nxu" "$W/own/adapter.nxu"
pack "$W/own" praise > /dev/null
list_it praise
R="$(hub proof "$(install praise)")"
want "a check by the trainer or the publisher is no second opinion" "^\(0, 0, \['own_check', 'own_check'\]\)$" \
  "$(field '(d["trainings"][0]["agree"], len(d["trainings"][0]["checks"]), [n["code"] for n in d["not_counted"]])' "$R")"

# --- 6. A computer that asks for post-quantum signatures ------------------------------------------------------------------
stop; start NEXUS_REQUIRE_PQ=1
R="$(hub proof "$CID")"
want "only records with such a signature count there" "^\(1, 1, 0, \['pq_required'\]\)$" \
  "$(field '(len(d["scores"]), len(d["trainings"]), d["trainings"][0]["agree"], [n["code"] for n in d["not_counted"]])' "$R")"
stop; start

# --- 7. What nobody can pack --------------------------------------------------------------------------------------------------
# refuse NAME CODE: $W/bad/evidence holds the records of the attempt; nothing may be left of it.
refuse() {
  local out
  if out="$(pack "$W/bad" attempt 2>&1)"; then fail "$1: packed"; fi
  want "$1" "$2" "$out"
  if [ -e "$W/pkg/attempt" ]; then fail "$1: a half-made package was left"; fi
}
fresh() { rm -rf "$W/bad"; mkdir -p "$W/bad/evidence"; cp -- "$LESSON/adapter.nxu" "$W/bad/adapter.nxu"; }
fresh; cp -- "$(find "$LESSON/scores" -name '*.json' | sort | head -1)" "$W/bad/evidence/better.json"
refuse "the good result of another model" 'proof_of_another_file:evidence/better\.json'
fresh; cp -- "$W/src/evidence/$PLAN.json" "$W/bad/evidence/plan.json"
# SECURITY: one digit of a signed number is changed (CWE-347).
python3 -I - "$W/src/evidence/$RUN.json" "$W/bad/evidence/run.json" <<'PY'
import json, sys
text = open(sys.argv[1]).read()
after = json.loads(text)["body"]["run"]["loss_after_micro"]
assert text.count(f'"loss_after_micro":{after}') == 1
open(sys.argv[2], "w").write(text.replace(f'"loss_after_micro":{after}', f'"loss_after_micro":{after - 1}'))
PY
refuse "a changed number" 'bad_proof:evidence/run\.json:bad_signature'
fresh; python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d["created_at"]="2026-12-22T12:00:00Z"; sys.stdout.write(json.dumps(d, sort_keys=True, separators=(",", ":")))' "$LESSON/bench.json" > "$W/bad/evidence/score.json"
refuse "a result that nobody signed" 'bad_proof:evidence/score\.json:unsigned'
fresh; python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d.update(kept=False, reason="loss_gain_too_small", loss_after_micro=d["loss_before_micro"]); d.pop("adapter_cid"); json.dump(d, open(sys.argv[2], "w"))' "$LESSON/run.json" "$W/dropped.json"
DROPPED="$(field 'd["result_cid"]' "$("$DISTIL" result --plan "$PLAN" --run "$W/dropped.json" --ledger "$W/ledger-2" --key-dir "$W/k/other")")"
"$DISTIL" export --ledger "$W/ledger-2" --out-dir "$W/all" > /dev/null
cp -- "$W/all/$DROPPED.json" "$W/bad/evidence/dropped.json"
refuse "a lesson whose adapter was dropped" 'bad_proof:evidence/dropped\.json:names_no_file'
fresh; python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d["model_name"]="/home/somebody/models/mine.gguf"; json.dump(d, open(sys.argv[2], "w"))' "$LESSON/bench.json" "$W/private.json"
"$BENCH" sign-result "$W/private.json" --key-dir "$W/k/tester" --out "$W/bad/evidence/score.json" > /dev/null
refuse "a private path inside a signed record" 'proof_has_private_text:evidence/score\.json'
fresh; printf 'Beats every other model.\n' > "$W/bad/evidence/praise.md"
refuse "a note among the records" 'file_not_allowed:evidence/praise\.md'
fresh; cp -- "$W/src/evidence/score.json" "$W/bad/evidence/a.json"; cp -- "$W/src/evidence/score.json" "$W/bad/evidence/b.json"
refuse "one record counted twice" 'proof_twice:evidence/b\.json'
fresh; cp -- "$W/src/evidence/$CHECK.json" "$W/bad/evidence/check.json"
refuse "a check without the result it is about" 'proof_of_another_file:evidence/check\.json'

# --- 8. Changed after the install, and strangers -------------------------------------------------------------------------------
F="$SHARED/installed/$CID/evidence/score.json"
chmod u+w "$F"; cp -- "$W/private.json" "$F"
want "a record that was changed after the install is noticed" '^409$' "$(proof "$CID" | tail -1)"
want "no token, no answer" '^40[13]$' "$(curl -s -o /dev/null -w '%{http_code}' "$U/v1/nexus/swarm/share/proof?cid=$CID")"
want "an address that is none" '^422$' "$(proof '..%2F..%2Fetc%2Fpasswd' | tail -1)"
want "an item that is not here" '^404$' "$(proof bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy | tail -1)"

# --- 9. Scores by hardware (CSH-31) ----------------------------------------------------------------------------------------------
hw() { curl -s -w '\n%{http_code}' "${A[@]}" "$U/v1/nexus/swarm/share/hardware?cid=$1"; }
post() { curl -s -w '\n%{http_code}' "${A[@]}" -H 'Content-Type: application/json' "$2" "$3" "$U/v1/nexus/swarm/$1"; }
want "without record sharing nothing is claimed" "^\(False, 0, \[\]\)$" "$(field '(d["running"], d["records"], d["files"])' "$(hw "$CID" | head -1)")"
want "scores by hardware need the token" '^40[13]$' "$(curl -s -o /dev/null -w '%{http_code}' "$U/v1/nexus/swarm/share/hardware?cid=$CID")"
want "scores for an address that is none" '^422$' "$(hw '..%2Fx' | tail -1)"
want "scores for an item that is not here" '^404$' "$(hw bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy | tail -1)"
# The swarm runs from here on; it asks no outside server and does not listen on the LAN.
"$BIN" swarm set lan_listen off > /dev/null
python3 -I - "$NEXUS_SWARM_SETTINGS" <<'PY'
import json, sys
s = json.load(open(sys.argv[1])); s["stun_servers"] = []
json.dump(s, open(sys.argv[1], "w"))
PY
stop; start NEXUS_SWARM_NETWORK=1
CONSENT="$(field 'd["consent"]["version"]' "$(curl -s "${A[@]}" "$U/v1/nexus/swarm/settings")")"
want "record sharing is switched on" '^200$' "$(post settings -d '{"enabled":true,"accept_consent":'"$CONSENT"',"share_community":true,"share_bench":true,"lan_listen":false}' | tail -1)"
for _ in $(seq 60); do grep -q '"running":true' <<< "$(curl -s "${A[@]}" "$U/v1/nexus/swarm/bench/status")" && break; sleep 0.5; done
want "the real result is taken" '^200$' "$(post bench/records --data-binary "@$W/src/evidence/score.json" | tail -1)"
same "30 questions are too few for a score by hardware" "(True, 1, [])" "$(field '(d["running"], d["records"], d["files"])' "$(hw "$CID" | head -1)")"
# Made up: the real result with more questions, and the kind of computer that this one is.
python3 -I - "$LESSON/bench.json" "$W/made-up.json" "$(hw "$CID" | head -1)" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
simd = "avx2-" if " avx2 " in open("/proc/cpuinfo").read() else ""
d.update(n_items=1319, value_micro=300000, hardware=f"cpu-{simd}{json.loads(sys.argv[3])['ram_gib']}g")
for k in ("item_scores_micro", "ci_low_micro", "ci_high_micro", "usage"):
    d.pop(k, None)
json.dump(d, open(sys.argv[2], "w"))
PY
"$BENCH" sign-result "$W/made-up.json" --key-dir "$W/k/somebody" --out "$W/made-up-signed.json" > /dev/null
want "a result with enough questions is taken" '^200$' "$(post bench/records --data-binary "@$W/made-up-signed.json" | tail -1)"
same "it is shown for the adapter, as one computer like this one" "[('adapter.nxu', [(1, True, 'gsm8k', 300000)])]" \
  "$(field '[(f["path"], [(c["hosts"], c["like_yours"], c["benchmarks"][0]["benchmark"], c["benchmarks"][0]["value_micro"]) for c in f["classes"]]) for f in d["files"]]' "$(hw "$CID" | head -1)")"
"$SHARE" --version
echo PASS
