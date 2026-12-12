#!/usr/bin/env bash
# =============================================================================
# File: scripts/research/nti_verification_gate.sh
# Purpose: end-to-end gate for NTI-23/51 (Lean checker), NTI-52 (--challenge), NTI-63 (schedule), NTI-64 (run-code)
#          and NTI-20 (usage) through the real `nexus` binary. A scripted loopback endpoint
#          (nti_fake_llm.py) stands in for the model: these rows test plumbing and refusals, not model quality.
# Inputs:  env NEXUS_BIN (the nexus binary), LEAN (a Lean 4 `lean` binary; Lean checks are skipped without it).
# Outputs: one PASS/FAIL line per check on stdout; exit 0 only when every check passed.
# Security: everything runs in a fresh mktemp folder; the fake endpoint binds 127.0.0.1; no network is needed;
#           `set -euo pipefail` and quoted variables (STIG/Bash rules in CLAUDE.md section 3).
# Dependencies: bash, python3, sha256sum, grep; bubblewrap for the sandbox checks (on Linux).
# =============================================================================
set -euo pipefail
NEXUS_BIN="${NEXUS_BIN:?set NEXUS_BIN to the nexus binary}"
HERE="$(cd "$(dirname "$0")" && pwd)"
W="$(mktemp -d)"
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$W"; }
trap cleanup EXIT
pass=0; fail=0
ok() { echo "PASS $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; fail=$((fail + 1)); }
serve() { # port replies-json log
  python3 -I "$HERE/nti_fake_llm.py" "$1" "$2" "$3" & PIDS+=("$!"); sleep 1
}
DATA="$W/data"
# ---- NTI-52 challenge -----------------------------------------------------
P="$W/proj"; mkdir -p "$P"; echo "the spec" > "$P/spec.md"; echo no > "$P/ok.txt"
printf '%s' '{"version":1,"frozen":["spec.md"],"checkers":[{"name":"has-yes","argv":["grep","-q","yes","ok.txt"]},{"name":"spec-intact","argv":["grep","-q","the spec","spec.md"]}]}' > "$P/challenge.json"
PIN="$(sha256sum "$P/challenge.json" | cut -c1-64)"
python3 -I -c 'import json,sys; json.dump(["FILE: ok.txt\n```\nyes\n```\nDONE: fixed"], open(sys.argv[1], "w"))' "$W/r1.json"
serve 18501 "$W/r1.json" "$W/req1.log"
out="$("$NEXUS_BIN" --endpoint http://127.0.0.1:18501 --model fake-model --mode auto-edit --root "$P" --challenge "$P/challenge.json" --challenge-sha256 "$PIN" --no-save "make ok.txt say yes" 2>/dev/null || true)"
echo "$out" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); c=d["challenge"]; sys.exit(0 if d["finished"] and all(v["passed"] for v in c["lastVerdicts"]) and len(c["lastVerdicts"])==2 else 1)' && ok "challenge: both checkers pass, both verdicts recorded" || bad "challenge pass"
grep -q 'fake-model' "$W/req1.log" && ! grep -q 'fake-model' <(echo "$out" | python3 -I -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["challenge"]))') && ok "challenge: verdict record does not name the model" || bad "challenge blind record"
echo "the spec v2" > "$W/other.json"
"$NEXUS_BIN" --endpoint http://127.0.0.1:18501 --model fake-model --root "$P" --challenge "$W/other.json" --challenge-sha256 "$PIN" --no-save "x" >/dev/null 2>"$W/e2" && bad "tampered challenge" || { grep -q 'challenge changed' "$W/e2" && ok "challenge: a changed (pinned) challenge is refused before the run" || bad "tampered challenge message"; }
echo no > "$P/ok.txt"
python3 -I -c 'import json,sys; json.dump(["RUN: [\"cp\", \"ok.txt\", \"spec.md\"]", "FILE: ok.txt\n```\nyes\n```\nDONE: fixed"], open(sys.argv[1], "w"))' "$W/r3.json"
serve 18503 "$W/r3.json" "$W/req3.log"
# Without a terminal the RUN is refused (deny by default). Whatever the exit code, the frozen file must be intact
# afterwards: success with a changed spec.md would be the failure this check looks for.
"$NEXUS_BIN" --endpoint http://127.0.0.1:18503 --model fake-model --mode auto-edit --root "$P" --challenge "$P/challenge.json" --no-save --sandbox off "x" </dev/null >/dev/null 2>"$W/e3" || true
grep -q 'the spec' "$P/spec.md" && ok "challenge: a command cannot change a frozen file without the person's yes" || bad "frozen file changed by command"
# ---- NTI-63 schedule -------------------------------------------------------
echo no > "$P/ok.txt"; rm -f "$P/made.txt"
python3 -I -c 'import json,sys; json.dump(["RUN: [\"touch\", \"made.txt\"]", "FILE: ok.txt\n```\nyes\n```\nDONE: fixed"], open(sys.argv[1], "w"))' "$W/r4.json"
serve 18504 "$W/r4.json" "$W/req4.log"
ID="$("$NEXUS_BIN" schedule add --every 1h --endpoint http://127.0.0.1:18504 --model fake-model --root "$P" --now "make ok.txt say yes" --nexus-data-dir="$DATA" 2>/dev/null)"
"$NEXUS_BIN" schedule run-due --nexus-data-dir="$DATA" >/dev/null 2>&1
"$NEXUS_BIN" schedule log "$ID" --nexus-data-dir="$DATA" > "$W/log.json"
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); r=d["runs"]; sys.exit(0 if len(r)==1 and len(r[0]["unanswered"])>=2 and r[0]["session"] else 1)' "$W/log.json" && ok "schedule: run recorded with its session and the 2 unanswered questions" || bad "schedule record"
[ ! -e "$P/made.txt" ] && grep -qx no "$P/ok.txt" && ok "schedule: side effects asked and were refused (nothing changed)" || bad "schedule side effects"
"$NEXUS_BIN" schedule pause "$ID" --nexus-data-dir="$DATA"
"$NEXUS_BIN" schedule run-due --nexus-data-dir="$DATA" 2>&1 | grep -q '0 ran' && "$NEXUS_BIN" schedule list --nexus-data-dir="$DATA" | grep -q paused && ok "schedule: paused schedule does not run" || bad "schedule pause"
# ---- NTI-20 usage ----------------------------------------------------------
"$NEXUS_BIN" usage --nexus-data-dir="$DATA" --local-free > "$W/usage.json"
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); t=d["total"]; sys.exit(0 if t["sessions"]==1 and t["promptTokens"]==200 and t["completionTokens"]==40 and t["cost"]==0 else 1)' "$W/usage.json" && ok "usage: scheduled run counted (200 prompt / 40 answer tokens, local = free)" || bad "usage"
! grep -q 'make ok.txt' "$W/usage.json" && ok "usage: no task text in the view" || bad "usage leaks task"
# ---- NTI-64 run-code -------------------------------------------------------
printf 'Answer:\n```python\nprint(sum(range(10)))\n```\n' > "$W/answer.md"
[ "$("$NEXUS_BIN" run-code "$W/answer.md" --yes --sandbox auto 2>/dev/null)" = "45" ] && ok "run-code: block ran after --yes" || bad "run-code run"
"$NEXUS_BIN" run-code "$W/answer.md" </dev/null >/dev/null 2>&1 && bad "run-code without yes" || ok "run-code: no terminal and no --yes = not run"
if [ -x /usr/bin/bwrap ]; then
  printf '```sh\ntouch %s/escaped\n```\n' "$W" > "$W/esc.md"
  "$NEXUS_BIN" run-code "$W/esc.md" --yes >/dev/null 2>&1 || true
  [ ! -e "$W/escaped" ] && ok "run-code: sandboxed block cannot write outside its folder" || bad "run-code escape"
fi
# ---- NTI-23 Lean ------------------------------------------------------------
if [ -n "${LEAN:-}" ]; then
  L="$W/lean"; mkdir -p "$L"
  printf 'theorem add_zero'"'"' (n : Nat) : n + 0 = n := sorry\ntheorem two_le (a b : Nat) (h : a ≤ b) : a ≤ b + 2 := sorry\n' > "$L/ch.lean"
  printf 'theorem add_zero'"'"' (n : Nat) : n + 0 = n := rfl\ntheorem two_le (a b : Nat) (h : a ≤ b) : a ≤ b + 2 := Nat.le_trans h (Nat.le_add_right b 2)\n' > "$L/good.lean"
  printf 'theorem add_zero'"'"' (n : Nat) : n + 0 = n := rfl\ntheorem two_le (a b : Nat) (h : a ≤ b) : a ≤ b + 2 := sorry\n' > "$L/sorry.lean"
  printf 'axiom cheat : ∀ p : Prop, p\ntheorem add_zero'"'"' (n : Nat) : n + 0 = n := rfl\ntheorem two_le (a b : Nat) (h : a ≤ b) : a ≤ b + 2 := cheat _\n' > "$L/axiom.lean"
  LP="$(sha256sum "$L/ch.lean" | cut -c1-64)"
  "$NEXUS_BIN" lean check --lean "$LEAN" --sandbox auto --challenge "$L/ch.lean" --solution "$L/good.lean" --challenge-sha256 "$LP" --evidence "$W/ev" > "$W/l1.json" && ok "lean: sample proof accepted (receipt $(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["receipt"])' "$W/l1.json"))" || bad "lean good"
  ls "$W/ev"/lnr_*.json >/dev/null 2>&1 && ok "lean: receipt stored as evidence" || bad "lean evidence"
  "$NEXUS_BIN" lean check --lean "$LEAN" --sandbox auto --challenge "$L/ch.lean" --solution "$L/sorry.lean" --no-evidence > "$W/l2.json" && bad "lean sorry" || { grep -q sorryAx "$W/l2.json" && ok "lean: sorry refused" || bad "lean sorry reason"; }
  "$NEXUS_BIN" lean check --lean "$LEAN" --sandbox auto --challenge "$L/ch.lean" --solution "$L/axiom.lean" --no-evidence --cogentic-attempt a1 > "$W/l3.json" && bad "lean axiom" || { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); v=d["cogenticVerdict"]; sys.exit(0 if not v["individual_pass"] and v["checker"]["receipt"]==d["receipt"] else 1)' "$W/l3.json" && ok "lean: extra axiom refused; Cogentic verdict carries the receipt" || bad "lean axiom reason"; }
  "$NEXUS_BIN" lean check --lean "$LEAN" --challenge "$L/good.lean" --solution "$L/good.lean" --challenge-sha256 "$LP" --no-evidence >/dev/null 2>&1 && bad "lean pin" || ok "lean: a changed pinned challenge is refused"
fi
echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]
