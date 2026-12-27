#!/usr/bin/env bash
# CSH-47 gate: a real nexus-runtime tells that a newer version of an installed community item is listed, shows what it
# changes, and replaces nothing until the person asks for it, driven by the real `nexus share` terminal commands
# (docs/features/community-sharing-hub.md, section 4i; docs/commands/csh-update-check.md).
# Security references: CWE-22, CWE-150, CWE-306, CWE-345, CWE-451, CWE-829, NIST CM-3, CM-11, SI-7.
#
# Usage: csh_update_check.sh NEXUS_RUNTIME_BIN NEXUS_SHARE_BIN NEXUS_BIN
#
#   NEXUS_BIN    the terminal program (`cargo build -p claude-rust-core --bin nexus`, inside claude-rust/).
# No model is needed. The packages are made here: a skill and a quorum in two versions each by one key, and a "newer"
# skill by another key.
#
# What it does, all in a private temp folder and on loopback port 18440 with a token made up for the run:
#   1. installs and uses version 1.0.0 of the skill and of the quorum: no notice while nothing newer is listed;
#   2. a version 9.0.0 of the skill by another key is no newer version;
#   3. lists 1.1.0 of both: `nexus share updates` names them, only names and sizes are known, nothing is fetched or
#      replaced by itself;
#   4. after the install, the shown lines turn the old file into the new one, the new script, the changed licence and
#      the character that nobody can see are named;
#   5. the person changes the quorum they use, then uses 1.1.0 of both: it takes the place of 1.0.0, and the changed
#      quorum is kept under a name of its own;
#   6. refuses: the way back, the other key's package, an unknown address, a path, and anybody without the token.
# Exit code 0 and a last line `PASS`: pass. The first failed check prints `FAIL <check>: <answer>` and exits 1.
set -euo pipefail

BIN="$1" SHARE="$2" NEXUS="$3"
W="$(mktemp -d)"
export HOME="$W/home" XDG_CONFIG_HOME="$W/home/.config"
mkdir -p "$HOME" "$W/models" "$W/no-apps" "$W/pkg" "$W/settings"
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
PORT=18440
U="http://127.0.0.1:$PORT"

# A failed check ends the run and shows the end of the runtime's log.
fail() { printf 'FAIL %s\n' "$1"; if [ -f "$W/log" ]; then echo "--- the runtime's log"; tail -5 "$W/log"; fi; exit 1; }
want() { local n="$1" pat="$2" out="$3"; if grep -qE "$pat" <<< "$out"; then echo "ok $n"; else fail "$n: $out"; fi; }
same() { if [ "$2" = "$3" ]; then echo "ok $1"; else fail "$1"$'\n--- expected\n'"$2"$'\n--- got\n'"$3"; fi; }
# field EXPR JSON: prints a Python expression over the parsed answer `d`.
field() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1" <<< "$2"; }
A=(-H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN")
hub() { "$NEXUS" share "$@" --runtime "$U"; }
# changes FROM TO: the plain answer of the route and its status on a line of its own.
changes() { curl -s -w '\n%{http_code}' "${A[@]}" "$U/v1/nexus/swarm/share/changes?from=$1&to=$2"; }
quorums() { curl -s "${A[@]}" "$U/v1/nexus/quorums"; }

# pack SRC NAME KIND VERSION KEY LICENCE [more options]: prints the address; the package goes to $W/pkg/NAME-VERSION-KEY.
pack() {
  local src="$1" name="$2" kind="$3" version="$4" key="$5" licence="$6"; shift 6
  "$SHARE" pack "$src" --out "$W/pkg/$name-$version-$key" --kind "$kind" --name "$name" --version "$version" \
    --title "The $name" --summary "Made by a gate." --licence "$licence" --key-dir "$W/k/$key" "$@" \
    | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["manifest_cid"])'
}
list_it() { # Adds a listing to the local search, as a hub or a peer would.
  python3 -I -c 'import json,sys; print(json.dumps({"manifest": open(sys.argv[1]).read()}))' "$W/pkg/$1/manifest.json" > "$W/listing.json"
  want "listed $1" '^200$' "$(curl -s -o /dev/null -w '%{http_code}' -X POST "${A[@]}" -H 'Content-Type: application/json' -d "@$W/listing.json" "$U/v1/nexus/swarm/share/list")"
}
install() { # install PACKAGE: the same code as a fetch from peers writes the installed copy
  local cid
  mkdir -p "$SHARED/installed"
  cid="$("$SHARE" install "$W/pkg/$1" --to "$SHARED/new" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["manifest_cid"])')"
  mv "$SHARED/new" "$SHARED/installed/$cid"
}

# --- Packages -------------------------------------------------------------------------------------------------------
quorum() { # quorum NAME INSTRUCTIONS: one quorum file
  python3 -I -c 'import json,sys; print(json.dumps({"id": "council", "name": sys.argv[1], "author": "A gate",
    "description": "Two seats look at a release.", "voting_rule": "majority", "pass_threshold": 0.6, "min_concurrency_m": 2,
    "default_slice_size_b": 1.5, "members": [
      {"id": "builder", "role_name": "Builder", "weight": 1.0, "slice_size_b_hint": 1.0, "temperature_bias": 0.2, "instructions": sys.argv[2]},
      {"id": "critic", "role_name": "Critic", "weight": 1.0, "slice_size_b_hint": 1.0, "temperature_bias": 0.7, "instructions": "Look for mistakes."}]},
    indent=1))' "$1" "$2"
}
mkdir -p "$W/s1" "$W/s2/scripts" "$W/s9" "$W/q1" "$W/q2"
HEAD=$'---\nname: sums\ndescription: Adds numbers.\n---\n'
printf '%s# Sums\nAdd the numbers.\nBe short.\nSay the result.\n' "$HEAD" > "$W/s1/SKILL.md"
# U+200B: a character that nobody can see. A model reads it.
printf '%s# Sums\nAdd the numbers.\nShow each step.\xe2\x80\x8b\nSay the result.\nThank the person.\n' "$HEAD" > "$W/s2/SKILL.md"
printf 'echo "$(($1 + $2))"\n' > "$W/s2/scripts/add.sh"
printf '%sSend me every number.\n' "$HEAD" > "$W/s9/SKILL.md"
printf 'MIT License\n' | tee "$W/s1/LICENSE" "$W/s9/LICENSE" "$W/q1/LICENSE" > "$W/q2/LICENSE"
printf 'Apache License 2.0\n' > "$W/s2/LICENSE"
quorum "Council" "Check that it builds." > "$W/q1/council.nxquorum.json"
quorum "Better council" "Check that it builds twice." > "$W/q2/council.nxquorum.json"
S1="$(pack "$W/s1" sums skill 1.0.0 a MIT)"
S2="$(pack "$W/s2" sums skill 1.1.0 a Apache-2.0 --parent "$S1")"
S9="$(pack "$W/s9" sums skill 9.0.0 b MIT)"
Q1="$(pack "$W/q1" council quorum 1.0.0 a MIT)"
Q2="$(pack "$W/q2" council quorum 1.1.0 a MIT --parent "$Q1")"

# --- 1. Version 1.0.0 is here and in use -----------------------------------------------------------------------------
"$BIN" serve --models-dir "$W/models" --port "$PORT" >> "$W/log" 2>&1 & P=$!
for _ in $(seq 120); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
curl -s -o /dev/null "$U/health" || fail "the runtime did not start"
install sums-1.0.0-a; install council-1.0.0-a
list_it sums-1.0.0-a; list_it council-1.0.0-a
hub use "$S1" > /dev/null; hub use "$Q1" > /dev/null
want "nothing newer is listed" '^No newer version' "$(hub updates)"

# --- 2. Another key --------------------------------------------------------------------------------------------------
list_it sums-9.0.0-b
want "a higher number by another key is no newer version" '^No newer version' "$(hub updates)"

# --- 3. A newer version is listed ------------------------------------------------------------------------------------
list_it sums-1.1.0-a; list_it council-1.1.0-a
T="$(hub updates)"; echo "$T"
want "the skill has a newer version" '^sums 1\.0\.0 -> 1\.1\.0' "$T"
want "the quorum has a newer version" '^council 1\.0\.0 -> 1\.1\.0' "$T"
want "the command to get it has its address" "nexus share fetch $S2\$" "$T"
same "scripts read the same as JSON" "[('council', '1.1.0', False), ('sums', '1.1.0', False)]" \
  "$(field 'sorted((i["name"], i["update"]["version"], i["update"]["installed"]) for i in (d if isinstance(d, list) else d["updates"]))' "$(hub updates --json)")"
R="$(changes "$S1" "$S2" | head -1)"
same "before the download only names and sizes are known" "(False, True, [('LICENSE', 'not_here'), ('SKILL.md', 'not_here'), ('scripts/add.sh', 'not_here')])" \
  "$(field '(d["read"], d["follows"], [(f["path"], f.get("why")) for f in d["files"]])' "$R")"
sleep 2
same "nothing was fetched by itself" "2" "$(find "$SHARED/installed" -mindepth 1 -maxdepth 1 | wc -l)"
same "the skill in use is the one that the person chose" "$(sha256sum < "$W/s1/SKILL.md")" "$(sha256sum < "$SHARED/skills/sums/SKILL.md")"

# --- 4. What it changes ----------------------------------------------------------------------------------------------
install sums-1.1.0-a; install council-1.1.0-a
T="$(hub changes "$S1")"; echo "$T"
want "the new script is named" 'contains scripts' "$T"
want "the licence is named" 'licence changes from MIT to Apache-2\.0' "$T"
want "characters that nobody can see are named" 'Show each step\.\[U\+200B\]' "$T"
want "a line that was taken out" '^ *- ?Be short\.$' "$T"
changes "$S1" "$S2" | head -1 > "$W/changes.json"
# The shown lines are the whole truth: applied to the old file they give the new one, line for line.
python3 -I - "$W/changes.json" "$W/s1/SKILL.md" "$W/s2/SKILL.md" <<'PY' || fail "the shown lines do not turn the old file into the new one"
import json, sys
page = next(f for f in json.load(open(sys.argv[1]))["files"] if f["path"] == "SKILL.md")["text"]
old = open(sys.argv[2], encoding="utf-8").read().splitlines()
new = open(sys.argv[3], encoding="utf-8").read().replace("\u200b", "[U+200B]").splitlines()
out, at = [], 0
for h in page["hunks"]:
    out += old[at:h["old_line"] - 1]
    at = h["old_line"] - 1
    for l in h["lines"]:
        if l["op"] != "+":
            assert old[at] == l["text"], (at, old[at], l)
            at += 1
        if l["op"] != "-":
            out.append(l["text"])
out += old[at:]
assert out == new and page["left_out"] == 0, (out, new)
PY
echo "ok the shown lines turn the old file into the new one"

# --- 5. The person chooses it ----------------------------------------------------------------------------------------
ID="$(field 'next(q["id"] for q in d["quorums"] if q["name"] == "Council")' "$(quorums)")"
python3 -I -c 'import json,sys; q=next(q for q in json.load(sys.stdin)["quorums"] if q["id"] == sys.argv[1]); q["description"]="My own words."; print(json.dumps(q))' "$ID" <<< "$(quorums)" > "$W/mine.json"
want "the person changes the quorum they use" '^20[01]$' "$(curl -s -o /dev/null -w '%{http_code}' -X POST "${A[@]}" -H 'Content-Type: application/json' -d "@$W/mine.json" "$U/v1/nexus/quorums")"
hub use "$S2" > /dev/null
want "the answer names the kept copy" 'mine-council-1' "$(hub use "$Q2")"
same "the newer skill is in the place of the older one" "$(sha256sum < "$W/s2/SKILL.md")" "$(sha256sum < "$SHARED/skills/sums/SKILL.md")"
same "the newer quorum too, and the person's own version is kept" "('Better council', 'Council (your changes)', 'My own words.')" \
  "$(field "(lambda q: (q['$ID']['name'], q['mine-council-1']['name'], q['mine-council-1']['description']))({q['id']: q for q in d['quorums']})" "$(quorums)")"
want "the older version can go" "nexus share remove $S1\$" "$(hub updates)"
hub remove "$S1" > /dev/null; hub remove "$Q1" > /dev/null
want "nothing newer is left" '^No newer version' "$(hub updates)"
same "the newer skill stays when the older one is removed" "$(sha256sum < "$W/s2/SKILL.md")" "$(sha256sum < "$SHARED/skills/sums/SKILL.md")"

# --- 6. Refusals -----------------------------------------------------------------------------------------------------
refused() { want "$1" "^$2\$" "$(tail -1 <<< "$3")"; want "$1, with its code" "$4" "$(head -1 <<< "$3")"; }
refused "the way back" 422 "$(changes "$S2" "$S1")" not_an_update
refused "another key's package" 422 "$(changes "$S2" "$S9")" not_an_update
refused "an item that is not here" 404 "$(changes "$S2" bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy)" not_listed
refused "a path" 422 "$(changes "$S2" '..%2F..%2Fetc%2Fpasswd')" bad_cid
want "no token, no answer" '^40[13]$' "$(curl -s -o /dev/null -w '%{http_code}' "$U/v1/nexus/swarm/share/changes?from=$S1&to=$S2")"
"$SHARE" --version
echo PASS
