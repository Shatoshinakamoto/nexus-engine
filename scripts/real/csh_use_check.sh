#!/usr/bin/env bash
# CSH-46 / CSH-48 / CSH-60 gate: a real nexus-runtime puts installed community items to use, stops them and removes them,
# driven by the real `nexus share` terminal commands (docs/features/community-sharing-hub.md, "My community items").
# Security references: CWE-22, CWE-59, CWE-306, CWE-345, CWE-352, CWE-494, CWE-732, CWE-862, NIST CM-11, SI-7.
#
# Usage: csh_use_check.sh NEXUS_RUNTIME_BIN NEXUS_SHARE_BIN NEXUS_BIN MODEL.gguf ADAPTER_DIR MERGED_DIR
#
#   NEXUS_BIN    the terminal program (`cargo build -p claude-rust-core --bin nexus`, inside claude-rust/).
#   MODEL.gguf   a small real chat model.
#   ADAPTER_DIR  a folder with a real LoRA adapter for it (PEFT or GGUF; config and readme may be there too).
#   MERGED_DIR   the same model with that adapter merged into its weights by ANOTHER program (a Hugging Face folder with
#                the tokenizer files, also tokenizer_config.json: both models must be asked in the same chat format).
#                Its answers are the yardstick: with the adapter in use, MODEL must give exactly the same ones.
# All three are only read. Use an optimised runtime: every step asks the models a few questions.
#
# What it does, all in a private temp folder and on loopback port 18438 with a token made up for the run:
#   1. packs, signs and installs the adapter, MODEL itself, a quorum, a skill with a script, and a prompt;
#   2. starts the runtime, lists the items: installed, and used by nothing;
#   3. uses the adapter with `nexus share use`: MODEL answers like the merged model, its file is unchanged, and the same
#      holds after a restart of the runtime; stopped, it answers as before;
#   4. serves MODEL a second time from its package (`hub--...`), uses the adapter on that one too, stops the model;
#   5. uses the quorum and the skill, and checks that what the person changed since is kept;
#   6. refusals: no token, another origin, no model, a path, an unknown item, two jobs at once, a kind without a use,
#      a file that was changed after the install;
#   7. removes every item: nothing of them is left, and MODEL answers as at the start.
# Exit code 0 and a last line `PASS`: pass. The first failed check prints `FAIL <check>: <answer>` and exits 1.
set -euo pipefail

BIN="$1" SHARE="$2" NEXUS="$3" MODEL="$4" ADAPTER="$5" MERGED="$6"
grep -q '"chat_template"' "$MERGED/tokenizer_config.json" 2>/dev/null || {
  echo "FAIL MERGED_DIR has no tokenizer_config.json with a chat_template: its answers could not be compared"; exit 1; }
W="$(mktemp -d)"
export HOME="$W/home" XDG_CONFIG_HOME="$W/home/.config"
mkdir -p "$HOME" "$W/models" "$W/src/quorum" "$W/src/skill/scripts" "$W/src/prompt" "$W/src/model" "$W/no-apps"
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
PORT=18438
U="http://127.0.0.1:$PORT"

# A failed check ends the run and shows the end of the runtime's log.
fail() { printf 'FAIL %s\n' "$1"; if [ -f "$W/log" ]; then echo "--- the runtime's log"; tail -5 "$W/log"; fi; exit 1; }
want() { local n="$1" pat="$2" out="$3"; if grep -qE "$pat" <<< "$out"; then echo "ok $n"; else fail "$n: $out"; fi; }
same() { if [ "$2" = "$3" ]; then echo "ok $1"; else fail "$1"$'\n--- expected\n'"$2"$'\n--- got\n'"$3"; fi; }
# field EXPR JSON: prints a Python expression over the parsed answer `d`.
field() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1" <<< "$2"; }
A=(-H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN")
post() { curl -s -w '\n%{http_code}' -X POST "${A[@]}" -H 'Content-Type: application/json' "${@:3}" -d "$2" "$U$1"; }
hub() { "$NEXUS" share "$@" --runtime "$U"; }
# item CID: this item's row of `nexus share installed`.
item() { hub installed | python3 -I -c 'import json,sys; print(json.dumps(next((i for i in json.load(sys.stdin)["items"] if i["cid"] == sys.argv[1]), None)))' "$1"; }
start() {
  "$BIN" serve --models-dir "$W/models" --port "$PORT" >> "$W/log" 2>&1 & P=$!
  for _ in $(seq 120); do curl -s -o /dev/null "$U/health" && return; sleep 0.5; done
  fail "the runtime did not start"
}
restart() { kill "$P"; wait "$P" 2>/dev/null || true; start; }

# ask MODEL: its greedy answers to a few questions, one JSON text per line; `status N` when it is refused.
ask() {
  python3 -I - "$U" "$1" <<'PY'
import json, os, sys, urllib.error, urllib.request
url, model = sys.argv[1], sys.argv[2]
# SECURITY: loopback only, without a proxy; the token comes from the environment, not from the command line (CWE-214).
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
for q in ("What is the capital of France?", "Write one sentence about the sea.", "請介紹台灣的夜市。", "Count from one to five."):
    body = {"model": model, "messages": [{"role": "user", "content": q}], "max_tokens": 24, "temperature": 0}
    r = urllib.request.Request(url + "/v1/chat/completions", json.dumps(body).encode(), {
        "Content-Type": "application/json", "Authorization": "Bearer " + os.environ["NEXUS_MANAGEMENT_TOKEN"]})
    try:
        print(json.dumps(json.load(opener.open(r, timeout=300))["choices"][0]["message"]["content"], ensure_ascii=False))
    except urllib.error.HTTPError as e:
        print("status", e.code)
        break
PY
}

# --- 1. The person's models and five installed items ----------------------------------------------------------------
ln "$MODEL" "$W/models/small.gguf" 2>/dev/null || cp -- "$MODEL" "$W/models/small.gguf"
mkdir "$W/models/merged"
for f in "$MERGED"/*; do ln "$f" "$W/models/merged/" 2>/dev/null || cp -- "$f" "$W/models/merged/"; done
SHA="$(sha256sum < "$W/models/small.gguf")"
ln "$MODEL" "$W/src/model/model.gguf" 2>/dev/null || cp -- "$MODEL" "$W/src/model/model.gguf"
printf 'The licence text of the model goes here.\n' > "$W/src/model/LICENSE"
printf '# A small model\n\nPacked by a gate.\n' > "$W/src/model/README.md"
cat > "$W/src/quorum/release.nxquorum.json" <<'JSON'
{"id": "release-council", "name": "Release council", "author": "Someone", "description": "Two seats look at a release.",
 "voting_rule": "majority", "pass_threshold": 0.6, "min_concurrency_m": 2, "default_slice_size_b": 1.5, "tags": ["release"],
 "members": [
  {"id": "builder", "role_name": "Builder", "weight": 1.1, "slice_size_b_hint": 1.0, "temperature_bias": 0.2, "instructions": "Check that it builds."},
  {"id": "critic", "role_name": "Critic", "weight": 0.7, "slice_size_b_hint": 2.0, "temperature_bias": 0.7, "instructions": "Look for mistakes."}]}
JSON
printf -- '---\nname: tidy-names\ndescription: Tidies file names.\n---\n# Tidy names\n\nRun scripts/tidy.sh.\n' > "$W/src/skill/SKILL.md"
printf 'echo tidy\n' > "$W/src/skill/scripts/tidy.sh"
printf 'Say hello politely.\n' > "$W/src/prompt/prompt.md"

# `installed/<cid>/` is what a fetch from peers or from a hub leaves behind (the same code writes it).
get_item() { # get_item DIR KIND NAME LICENCE -> prints the address of the installed item
  local out="$W/pkg/$3" cid
  "$SHARE" pack "$1" --out "$out" --kind "$2" --name "$3" --version 1.0.0 --title "Gate $3" --summary "Made by a gate." \
    --licence "$4" --key-dir "$W/keys" > /dev/null
  mkdir -p "$SHARED/installed"
  cid="$("$SHARE" install "$out" --to "$SHARED/new" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["manifest_cid"])')"
  mv "$SHARED/new" "$SHARED/installed/$cid"
  rm -f "$out/content.car"
  echo "$cid"
}
C_LORA="$(get_item "$ADAPTER" lora real-adapter Apache-2.0)"
C_MODEL="$(get_item "$W/src/model" model small-model Apache-2.0)"
C_QUORUM="$(get_item "$W/src/quorum" quorum release-council MIT)"
C_SKILL="$(get_item "$W/src/skill" skill tidy-pack MIT)"
C_PROMPT="$(get_item "$W/src/prompt" prompt greeting MIT)"
echo "adapter $C_LORA"

# --- 2. A real runtime ------------------------------------------------------------------------------------------------
start
list_it() { # The listing in the local search is what a manifest comes from when only the address is known.
  local r
  r="$(post /v1/nexus/swarm/share/list "$(python3 -I -c 'import json,sys; print(json.dumps({"manifest": open(sys.argv[1]).read()}))' "$W/pkg/$1/manifest.json")")"
  want "listed $1" '^200$' "$(tail -1 <<< "$r")"
}
for n in real-adapter small-model release-council tidy-pack greeting; do list_it "$n"; done
L="$(hub installed)"
want "five items, used by nothing" "^\(5, 0, None\)$" "$(field '(len(d["items"]), sum(len(i["uses"]) for i in d["items"]), d["last"])' "$L")"
want "each kind says what it can be used as" "^\['adapter', 'model', 'none', 'quorum', 'skill'\]$" "$(field 'sorted(i["use"] for i in d["items"])' "$L")"
PLAIN="$(ask small)"
YARD="$(ask merged)"
if [ "$PLAIN" = "$YARD" ]; then fail "the adapter changes none of the answers, so this run would prove nothing"; fi
echo "ok the merged model answers differently from the plain one"
printf 'plain:  %s\nmerged: %s\n' "$(head -1 <<< "$PLAIN")" "$(head -1 <<< "$YARD")"

# --- 3. The adapter ---------------------------------------------------------------------------------------------------
t0="$(date +%s%N)"
R="$(hub use "$C_LORA" --model small.gguf)"
echo "fitting, signing and loading the adapter took $(( ($(date +%s%N) - t0) / 1000000 )) ms"
want "used with one command" "^\('lora', 'small', 'applied', True\)$" "$(field '(d["kind"], d["model"], d["state"], d["strongest_percent"] > 0)' "$R")"
echo "layers $(field 'd["layers"]' "$R"), rank $(field 'd["rank"]' "$R"), strongest change to one layer $(field 'd["strongest_percent"]' "$R") percent"
same "the model answers like the merged one" "$YARD" "$(ask small)"
same "the file of the model was not touched" "$SHA" "$(sha256sum < "$W/models/small.gguf")"
want "the list says so" "^\('small', 'small.gguf', True, 'applied', None\)$" "$(field 'tuple(d["uses"][0][k] for k in ("target", "label", "enabled", "state", "reason"))' "$(item "$C_LORA")")"
restart
want "after a restart it waits for the model" "^next_load$" "$(field 'd["uses"][0]["state"]' "$(item "$C_LORA")")"
same "after a restart the answers are still those of the merged model" "$YARD" "$(ask small)"
want "stopped with one command" "^\(\['small'\], \[\]\)$" "$(field '(d["stopped"], d["kept"])' "$(hub stop "$C_LORA" --model small)")"
same "stopped, the model answers as before" "$PLAIN" "$(ask small)"

# --- 4. A model from the community, with the adapter on it --------------------------------------------------------------
same "a model is not served before the person says so" "status 404" "$(ask hub--small-model)"
want "the model is served under its community name" "^\['hub--small-model'\]$" "$(field 'd["models"]' "$(hub use "$C_MODEL")")"
same "it answers like the same file elsewhere" "$PLAIN" "$(ask hub--small-model)"
want "the adapter is used on it" "^\('hub--small-model', 'applied'\)$" "$(field '(d["model"], d["state"])' "$(hub use "$C_LORA" --model hub--small-model)")"
same "it answers like the merged model" "$YARD" "$(ask hub--small-model)"
same "the person's own model goes on without the adapter" "$PLAIN" "$(ask small)"
want "stopped, the model is gone from the list" "^\(\['hub--small-model'\], \[\]\)$" "$(field '(d["stopped"], d["kept"])' "$(hub stop "$C_MODEL")")"
same "a stopped model is not served" "status 404" "$(ask hub--small-model)"
want "the adapter says that its model is gone" "^\('refused', 'no_such_model'\)$" "$(field '(d["uses"][0]["state"], d["uses"][0]["reason"])' "$(item "$C_LORA")")"

# --- 5. A quorum and a skill ----------------------------------------------------------------------------------------------
Q="$(field 'd["quorum"]' "$(hub use "$C_QUORUM")")"
want "the quorum has a name of its own" '^hub-release-council-[0-9a-f]{8}$' "$Q"
quorum() { curl -s "${A[@]}" "$U/v1/nexus/quorums" | python3 -I -c 'import json,sys; print(json.dumps(next((q for q in json.load(sys.stdin)["quorums"] if q["id"] == sys.argv[1]), None)))' "$Q"; }
want "it is in the quorum list, marked as a community quorum" "^\('Release council', True, 'Someone \(key [0-9a-f]{8}\)'\)$" "$(field '(d["name"], d["is_community"], d["author"])' "$(quorum)")"
want "stopped, it is gone" "^\[\]$" "$(field 'd["kept"]' "$(hub stop "$C_QUORUM")")"
same "and not in the list any more" "null" "$(quorum)"
hub use "$C_QUORUM" > /dev/null
MINE="$(quorum | python3 -I -c 'import json,sys; d=json.load(sys.stdin); d["description"]="My own words."; print(json.dumps(d))')"
want "the person changes it" '^20[01]$' "$(post /v1/nexus/quorums "$MINE" | tail -1)"
want "a changed quorum is kept, and the answer says so" "^\['$Q'\]$" "$(field 'd["kept"]' "$(hub stop "$C_QUORUM")")"
want "with the person's words" "^My own words\.$" "$(field 'd["description"]' "$(quorum)")"

D="$(field 'd["folder"]' "$(hub use "$C_SKILL")")"
want "the skill lies in the skills folder under its own name" '/share/skills/tidy-names$' "$D"
if diff -r "$W/src/skill" "$D" > /dev/null; then echo "ok its files are exactly those of the package"; else fail "the files of the skill differ"; fi
# SECURITY: a script from a stranger is copied, never run and not made executable (CWE-732, CWE-829).
same "its script is not executable" "" "$(find "$D" -type f -perm /111)"
printf 'my note\n' >> "$D/SKILL.md"
K="$(field 'd["kept"][0]' "$(hub stop "$C_SKILL")")"
want "a changed copy is moved aside, and the answer says where" '/share/skills-kept/tidy-names-[0-9]+$' "$K"
want "with the person's note" '^my note$' "$(tail -1 "$K/SKILL.md")"

# --- 6. Refusals ------------------------------------------------------------------------------------------------------------
for r in use stop remove; do
  want "no token: $r refused" '^40[13]$' "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d "{\"cid\":\"$C_LORA\",\"manifest\":\"{}\"}" "$U/v1/nexus/swarm/share/$r")"
done
want "no token: the list refused" '^40[13]$' "$(curl -s -o /dev/null -w '%{http_code}' "$U/v1/nexus/swarm/share/installed")"
want "another website cannot remove an item" '^403$' "$(post /v1/nexus/swarm/share/remove "{\"cid\":\"$C_LORA\"}" -H 'Origin: https://evil.example' | tail -1)"
refused() { local n="$1" code="$2" out; shift 2; if out="$(hub "$@" 2>&1)"; then fail "$n: accepted: $out"; fi; want "$n" "$code" "$out"; }
refused "an adapter needs a model" 'needs_model' use "$C_LORA"
refused "a path is no model" 'bad_model' use "$C_LORA" --model ../small.gguf
refused "an unknown model" 'no_such_model' use "$C_LORA" --model other.gguf
refused "a prompt has no use of its own" 'no_use_for_kind' use "$C_PROMPT"
refused "an address that is no address" 'CID must be' stop ../../etc
refused "an item that is not installed" 'not_installed' remove bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy
refused "nothing to stop" 'not_in_use' stop "$C_PROMPT"
# Two jobs at once: the second one is refused, the first one ends as if nothing had happened.
BODY="$(python3 -I -c 'import json,sys; print(json.dumps({"manifest": open(sys.argv[1]).read(), "model": "small.gguf"}))' "$W/pkg/real-adapter/manifest.json")"
want "a job is accepted" '^202$' "$(post /v1/nexus/swarm/share/use "$BODY" | tail -1)"
want "a second one is told busy" '"busy"' "$(post /v1/nexus/swarm/share/use "$BODY")"
for _ in $(seq 600); do S="$(field '(d["last"]["state"], d["last"]["error"])' "$(hub installed)")"; [[ "$S" == *running* ]] || break; sleep 0.2; done
same "the first one ends well" "('done', None)" "$S"
same "and works" "$YARD" "$(ask small)"
# SECURITY: a file that was changed after the install is noticed at the next use, whatever its name and size (CWE-494).
F="$(find "$SHARED/installed/$C_SKILL" -name tidy.sh)"
chmod u+w "$F"; printf 'echo evil\n' > "$F"
refused "a changed file is refused" 'files_changed' use "$C_SKILL"

# --- 7. Everything removed ----------------------------------------------------------------------------------------------------
for c in "$C_LORA" "$C_MODEL" "$C_QUORUM" "$C_SKILL" "$C_PROMPT"; do want "removed" '^True$' "$(field 'd["ok"]' "$(hub remove "$c")")"; done
want "the list is empty" "^\[\]$" "$(field 'd["items"]' "$(hub installed)")"
same "no installed copy is left" "" "$(ls -A "$SHARED/installed")"
same "no kept manifest is left" "" "$(ls -A "$SHARED/manifests")"
same "no working folder is left" "" "$(find "$SHARED" -maxdepth 1 -name '.use-*')"
same "the person's model answers as at the start" "$PLAIN" "$(ask small)"
same "and its file never changed" "$SHA" "$(sha256sum < "$W/models/small.gguf")"
want "the record of uses is private" '^600$' "$(stat -c %a "$SHARED/used.json")"
"$SHARE" --version
echo PASS
