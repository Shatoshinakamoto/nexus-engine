#!/usr/bin/env bash
# CSH-PC-3b gate: a real nexus-runtime and the real `nexus-share` tool pack a skill that has Windows line endings,
# the runtime keeps its publisher key and its peer swarm in the folders it is told to use, and its status names the
# hub access key that is really used (docs/features/community-sharing-hub.md, sections "Skill files with Windows
# line endings", "Where the publisher key and the community folder are kept" and "Giving the key").
# Security references: CWE-345, CWE-353, CWE-532, CWE-636, CWE-668, CWE-732, NIST AC-3, NIST SC-12.
#
# Usage: csh_keys_check.sh NEXUS_RUNTIME_BIN NEXUS_SHARE_BIN        (debug builds are fine)
#
# Why it exists (PC findings 2026-12-22 on Windows 11, engine 5e7e037e5):
#   1. git on Windows checks text files out with CRLF line endings (core.autocrlf=true), and every such SKILL.md
#      was refused as `bad_skill`, in NEXUS Desktop, in the IDE and in `nexus-share pack`;
#   2. a NEXUS Desktop test copy with its own data folder (`--nexus-data-dir`) wrote its new signing key into the
#      person's usual `~/.nexus/share-keys`;
#   3. the same copy also used the person's peer swarm folder: their node identity, their consent, their packages
#      and the hub key they had saved (peer swarm plan row SWM-20);
#   4. an empty NEXUS_SHARE_HUB_KEY made the status say that the hub key came from the environment, while the saved
#      key was used.
#
# What it does, all in a private temp folder and on loopback port 18438 with a token made up for the run:
#   1. writes one skill three times: with a byte order mark and CRLF line endings (as Windows tools save it), with
#      CRLF only (as git on Windows checks it out) and with LF, plus two broken CRLF skills;
#   2. makes "what the person already has": a signing key with `nexus-share pack --key-dir ~/.nexus/share-keys`, and
#      a peer swarm that is on, with a node identity, in the usual settings folder;
#   3. runtime with nothing set: packs the CRLF skills through POST share/pack; the package is signed with the
#      key the person already has, and the installed files equal the source files byte for byte; a hub and its key
#      are saved;
#   4. `nexus-share pack` does the same; the CRLF and the LF skill get different addresses; the broken skills are
#      still refused;
#   5. runtime with NEXUS_SHARE_KEY_DIR and NEXUS_SWARM_SETTINGS (what NEXUS Desktop sets for a `--nexus-data-dir`
#      copy): new keys, packages and settings are made in that copy's folders, owner-only; its swarm is off until
#      someone accepts it there; the usual key folder and swarm folder are byte for byte what they were;
#   6. a copy whose swarm folder is a link to the usual one keeps the identity the person had (the documented way to
#      keep the old folder);
#   7. runtimes with an empty, an unusable and a good value: the usual key folder counts again, and the hub status
#      names the access key that is used.
# The skills are fixtures: this gate checks the checks and the folders, not what a skill does.
# Exit code 0 and a last line `PASS`: pass. The first failed check prints `FAIL <check>: <answer>` and exits 1.
#
# SECURITY checks: the signed bytes are the bytes on disk, never a "normalised" copy, so what the person reviewed
# is what is signed (CWE-345, CWE-353); a separate key folder is created owner-only with an owner-only key file
# (CWE-732) and is never mixed with the person's usual key (CWE-668, least surprise for a signing identity,
# NIST SP 800-57 key separation); a key folder can never be published, whichever folder it is (CWE-200, CWE-522);
# consent given in one folder is not consent in another (NIST AC-3). The private key is never printed: only SHA-256
# digests of the key file are compared. The hub access keys are made up for the run and must not be in any answer or
# log line (CWE-532).
# No packet leaves the computer: the swarm is on in the settings only (NEXUS_SWARM_NETWORK=0 keeps its network off),
# and the saved hub is an example.org address that is never contacted.
set -euo pipefail

BIN="$1"
SHARE="$2"
W="$(mktemp -d)"
export HOME="$W/home" XDG_CONFIG_HOME="$W/home/.config"
USUAL="$HOME/.nexus/share-keys"
OWN="$W/copy/share-keys"
UCFG="$HOME/.config/nexus"     # the usual settings folder: swarm.json, and swarm/ beside it
OSWARM="$W/copy/peer-swarm"    # the same two inside the copy's data folder
mkdir -p "$HOME/work" "$W/models" "$W/out"
# SECURITY: the swarm is switched on in the settings of this run, so its network is kept off for every runtime here.
export NEXUS_SWARM_NETWORK=0
# SECURITY: a random token for this run only; never printed.
NEXUS_MANAGEMENT_TOKEN="$(python3 -I -c 'import secrets;print(secrets.token_hex(32))')"
export NEXUS_MANAGEMENT_TOKEN
# Two made-up hub access keys: one is saved, one is given in the environment. They open nothing; a comparison never
# prints them.
HUB_SAVED="saved-$(python3 -I -c 'import secrets;print(secrets.token_hex(8))')"
HUB_GIVEN="given-$(python3 -I -c 'import secrets;print(secrets.token_hex(8))')"
P=""
trap '[ -n "$P" ] && kill "$P" 2>/dev/null || true; rm -rf "$W"' EXIT

# --- 1. Fixtures -----------------------------------------------------------------------------------------------
python3 -I - "$HOME/work" <<'PY'
import os, sys
w = sys.argv[1]
front = ["---", "name: tidy-notes", "description: Tidies meeting notes into a short list.", "---"]
body = ["", "# Tidy notes", "", "1. Read the notes.", "2. Write the three main points.", ""]

def skill(folder, lines, eol, bom=False):
    os.makedirs(f"{w}/{folder}", exist_ok=True)
    data = (b"\xef\xbb\xbf" if bom else b"") + eol.join(lines).encode()
    open(f"{w}/{folder}/SKILL.md", "wb").write(data)
    # A second text file with the same line endings, to show that no file of the package is rewritten.
    open(f"{w}/{folder}/steps.txt", "wb").write(eol.join(["first", "second", ""]).encode())

skill("crlf-bom", front + body, "\r\n", bom=True)   # saved by a Windows editor
skill("crlf", front + body, "\r\n")                 # checked out by git on Windows
skill("lf", front + body, "\n")
skill("no-description", ["---", "name: tidy-notes", "---"] + body, "\r\n")
skill("not-closed", ["---", "name: tidy-notes", "description: Never closed."] + body, "\r\n")
os.makedirs(f"{w}/persona", exist_ok=True)
open(f"{w}/persona/prompt.md", "w").write("# Persona\n\nBe brief.\n")
PY

want() { local n="$1" pat="$2" out="$3"; if grep -qE "$pat" <<< "$out"; then echo "ok $n"; else echo "FAIL $n: $out"; exit 1; fi; }
# field EXPR JSON: prints a Python expression over the parsed answer `d` (a last line with a status code is cut).
field() { python3 -I -c 'import json,sys; t=sys.stdin.read().strip(); t=t.rsplit("\n",1)[0] if t.rsplit("\n",1)[-1].isdigit() else t; d=json.loads(t); print(eval(sys.argv[1]))' "$1" <<< "$2"; }
# digest FILE: the SHA-256 of a file (used for the key file, so the key itself is never shown).
digest() { sha256sum "$1" | cut -d' ' -f1; }
# listing DIR: names, modes and SHA-256 digests of everything in a folder, to prove that nothing was added,
# removed or changed. Only compared, never printed.
listing() { (cd "$1" && find . -printf '%p %m\n' | sort && find . -type f -exec sha256sum {} + | sort); }
# swarm_listing: the same for the person's usual swarm: `swarm.json` and everything in `swarm/`. Other settings in
# that folder (growth limits, retrieval) belong to the account and are not part of the swarm.
swarm_listing() { sha256sum < "$UCFG/swarm.json"; listing "$UCFG/swarm"; }
cli_pack() { # cli_pack SRC OUT NAME KEYDIR [more options] -> prints the answer, or the error line
  "$SHARE" pack "$HOME/work/$1" --out "$W/out/$2" --kind skill --name "$3" --version 1.0.0 --title "Tidy notes" \
    --summary "Fixture for the key gate." --licence CC0-1.0 --key-dir "$4" "${@:5}" 2>&1 || true
}
# same_bytes SRC INSTALLED: every file of the source folder is in the installed folder with the same bytes.
same_bytes() { diff -r "$1" "$2" > /dev/null && cmp -s "$1/SKILL.md" "$2/SKILL.md"; }

# --- 2. What the person already has: a signing key, and a peer swarm that is on ----------------------------------
r="$("$SHARE" pack "$HOME/work/persona" --out "$W/out/persona" --kind prompt --name persona --version 1.0.0 \
  --title Persona --summary "Fixture." --licence CC0-1.0 --key-dir "$USUAL")"
K_USUAL="$(field 'd["publisher_key"]' "$r")"
want "the usual key exists" '^[0-9a-f]{64}$' "$K_USUAL"
D_USUAL="$(digest "$USUAL/share-ed25519.pk8")"
want "the person accepted the swarm in the usual folder" '"enabled": true' "$("$BIN" swarm enable --accept)"
N_USUAL="$(field 'd["node_id"]' "$("$BIN" swarm identity)")"
want "the usual swarm has a node identity" '^[0-9a-f]{64}$' "$N_USUAL"
want "it is in the usual folder, owner-only" '^600 700$' "$(stat -c %a "$UCFG/swarm/identity.pk8") $(stat -c %a "$UCFG/swarm")"

# --- 3. A runtime with nothing set -------------------------------------------------------------------------------
U=http://127.0.0.1:18438
A=(-H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN")
start() { # start [NAME=VALUE]...: starts the runtime with extra environment values and waits until it answers
  env "$@" "$BIN" serve --models-dir "$W/models" --port 18438 >> "$W/log" 2>&1 & P=$!
  for _ in $(seq 120); do curl -s -o /dev/null "$U/health" && return 0; sleep 0.5; done
  echo "FAIL the runtime did not start"; exit 1
}
stop() { kill "$P" 2>/dev/null || true; wait "$P" 2>/dev/null || true; P=""; }
S=/v1/nexus/swarm/share/pack
post() { curl -s -w '\n%{http_code}' -X POST "${A[@]}" -H 'Content-Type: application/json' -d "$2" "$U$1"; }
body() { # body FOLDER NAME VERSION [EXTRA_JSON]
  python3 -I -c 'import json,sys; b=dict(source=sys.argv[1],kind="skill",name=sys.argv[2],version=sys.argv[3],title="Tidy notes",summary="Fixture for the key gate.",licence="CC0-1.0"); b.update(json.loads(sys.argv[4])); print(json.dumps(b))' "$HOME/work/$1" "$2" "$3" "${4:-{\}}"
}
pkg() { find "$UCFG" -type d -name "$1" | head -1; }
get() { curl -s "${A[@]}" "$U$1"; }
# swarm_is: "STATE NODE_ID" as the runtime reports them ("off None" for a fresh folder).
swarm_is() { field '"%s %s" % (d["state"], d["node_id"])' "$(get /v1/nexus/swarm/status)"; }
# hub_key: where the runtime says the hub access key comes from (none, saved, environment, invalid), or "no hub".
hub_key() { field 'd["access_key"] if d["set"] else "no hub"' "$(get /v1/nexus/swarm/share/hub/status)"; }

unset NEXUS_SHARE_KEY_DIR NEXUS_SWARM_SETTINGS NEXUS_SHARE_HUB_KEY
start
want "a runtime with nothing set is the person's own peer" "^on $N_USUAL$" "$(swarm_is)"
r="$(post /v1/nexus/swarm/share/hub/settings "{\"url\":\"https://hub.example.org\",\"access_key\":\"$HUB_SAVED\"}")"
want "a hub and its access key are saved" '^200$' "$(tail -1 <<< "$r")"
want "the status names the saved key" '^saved$' "$(hub_key)"
r="$(post $S "$(body crlf-bom tidy-bom 1.0.0 '{"dry_run":true}')")"
want "review of a CRLF skill with a byte order mark answers 200" '^200$' "$(tail -1 <<< "$r")"
want "review lists both files and finds nothing to remove" "^\(\['SKILL.md', 'steps.txt'\], 0\)$" "$(field '(sorted(f["path"] for f in d["review"]["files"]), d["review"]["redaction"]["removed"])' "$r")"
r="$(post $S "$(body crlf-bom tidy-bom 1.0.0)")"
want "runtime packs the CRLF skill with a byte order mark" '^200$' "$(tail -1 <<< "$r")"
want "it is signed with the key the person already has" "^$K_USUAL$" "$(field 'd["packed"]["publisher_key"]' "$r")"
want "nexus-share installs it (the checks run again on install)" '"ok": true' "$("$SHARE" install "$(pkg tidy-bom-1.0.0)" --to "$W/out/inst-bom" 2>&1 || true)"
if same_bytes "$HOME/work/crlf-bom" "$W/out/inst-bom"; then echo "ok installed files equal the source byte for byte (mark and CRLF kept)"; else echo "FAIL the package changed the bytes"; exit 1; fi
want "the installed skill still starts with the byte order mark" '^efbbbf2d2d2d0d0a$' "$(head -c 8 "$W/out/inst-bom/SKILL.md" | od -An -tx1 | tr -d ' \n')"
r="$(post $S "$(body crlf tidy-crlf 1.0.0 '{"hybrid":true}')")"
want "runtime packs the CRLF skill (git on Windows)" '^200$' "$(tail -1 <<< "$r")"
want "verify with nexus-share, both signatures" '"ok": true' "$("$SHARE" verify "$(pkg tidy-crlf-1.0.0)" --require-pq)"
want "CRLF skill without a description is still refused" 'bad_skill' "$(post $S "$(body no-description tidy-bad 1.0.0)")"
want "CRLF skill that never closes its header is still refused" 'bad_skill' "$(post $S "$(body not-closed tidy-bad 1.0.0)")"
want "the usual key file is unchanged after use" "^$D_USUAL$" "$(digest "$USUAL/share-ed25519.pk8")"
stop

# --- 4. The command-line tool --------------------------------------------------------------------------------------
r="$(cli_pack crlf-bom cli-bom tidy-notes "$USUAL")"
want "nexus-share packs the CRLF skill with a byte order mark" '^[0-9a-f]{64}$' "$(field 'd["publisher_key"]' "$r")"
want "nexus-share installs its own package" '"ok": true' "$("$SHARE" install "$W/out/cli-bom" --to "$W/out/inst-cli" 2>&1 || true)"
if same_bytes "$HOME/work/crlf-bom" "$W/out/inst-cli"; then echo "ok nexus-share kept the bytes too"; else echo "FAIL nexus-share changed the bytes"; exit 1; fi
ROOT_CRLF="$(field 'd["root_cid"]' "$(cli_pack crlf cli-crlf tidy-notes "$USUAL")")"
ROOT_LF="$(field 'd["root_cid"]' "$(cli_pack lf cli-lf tidy-notes "$USUAL")")"
want "the CRLF and the LF skill are both packed" '^b[a-z2-7]{20,} b[a-z2-7]{20,}$' "$ROOT_CRLF $ROOT_LF"
if [ "$ROOT_CRLF" != "$ROOT_LF" ]; then echo "ok other line endings are other bytes, so another address"; else echo "FAIL line endings were normalised"; exit 1; fi
want "nexus-share refuses the skill without a description" 'bad_skill' "$(cli_pack no-description cli-bad1 tidy-notes "$USUAL")"
want "nexus-share refuses the skill that never closes its header" 'bad_skill' "$(cli_pack not-closed cli-bad2 tidy-notes "$USUAL")"

# --- 5. A runtime with its own folders (what NEXUS Desktop sets for a --nexus-data-dir copy) -----------------------
# The usual folders as they are now: the Ed25519 key from step 2 and the ML-DSA-65 key the hybrid pack of step 3 made;
# the swarm settings, node identity, packages and hub settings.
L_USUAL="$(listing "$USUAL")"
L_SWARM="$(swarm_listing)"
want "the usual folder holds the two keys of the person" '^2$' "$(find "$USUAL" -type f | wc -l)"
start "NEXUS_SHARE_KEY_DIR=$OWN" "NEXUS_SWARM_SETTINGS=$OSWARM/swarm.json"
want "the copy's swarm folder is made for its owner only" '^700$' "$(stat -c %a "$OSWARM")"
want "the copy starts with the swarm off and no identity" '^off None$' "$(swarm_is)"
want "nobody accepted the consent text there" '^\(False, 0\)$' "$(field '(d["settings"]["enabled"], d["settings"]["consent_accepted_version"])' "$(get /v1/nexus/swarm/settings)")"
want "turning it on there asks for consent, whatever the usual folder says" 'accept_consent' "$(post /v1/nexus/swarm/settings '{"enabled":true}')"
want "the copy knows no hub and no hub key" '^no hub$' "$(hub_key)"
want "the copy lists none of the person's packages" '^\[\]$' "$(field 'd["packages"]' "$(get /v1/nexus/swarm/share/status)")"
r="$(post $S "$(body crlf tidy-own 1.0.0)")"
want "runtime with its own key folder packs" '^200$' "$(tail -1 <<< "$r")"
K_OWN="$(field 'd["packed"]["publisher_key"]' "$r")"
want "it made a key of its own" '^[0-9a-f]{64}$' "$K_OWN"
if [ "$K_OWN" != "$K_USUAL" ]; then echo "ok the copy signs with its own key, not the person's usual key"; else echo "FAIL the usual key was used"; exit 1; fi
want "the new key is in the named folder, owner-only" '^600 700$' "$(stat -c %a "$OWN/share-ed25519.pk8") $(stat -c %a "$OWN")"
want "the usual key file is byte for byte what it was" "^$D_USUAL$" "$(digest "$USUAL/share-ed25519.pk8")"
if [ "$(listing "$USUAL")" = "$L_USUAL" ]; then echo "ok nothing was added to or changed in the usual key folder"; else echo "FAIL the usual key folder changed"; exit 1; fi
r="$(post $S "$(body crlf tidy-own 1.0.1 '{"hybrid":true}')")"
want "the copy uses its key again, also for a hybrid signature" "^\('$K_OWN', True\)$" "$(field '(d["packed"]["publisher_key"], d["packed"]["hybrid"])' "$r")"
want "the copy's second key is in its own folder too" '^2$' "$(find "$OWN" -type f | wc -l)"
if [ "$(listing "$USUAL")" = "$L_USUAL" ]; then echo "ok the usual key folder is still unchanged after the hybrid signature"; else echo "FAIL the usual key folder changed"; exit 1; fi
want "its packages are in its own swarm folder" '^2$' "$(find "$OSWARM/swarm/share/packages" -mindepth 1 -maxdepth 1 -type d | wc -l)"
want "the copy's key folder cannot be published" 'source_not_allowed' "$(post $S "$(python3 -I -c 'import json,sys; print(json.dumps(dict(source=sys.argv[1],kind="prompt",name="keys",version="1.0.0",title="Keys",summary="No.",licence="CC0-1.0")))' "$OWN")")"
stop
N_OWN="$(field 'd["node_id"]' "$("$BIN" swarm --settings "$OSWARM/swarm.json" identity)")"
want "the copy's node identity is a new one" '^[0-9a-f]{64}$' "$N_OWN"
if [ "$N_OWN" != "$N_USUAL" ]; then echo "ok the copy is another peer than the person's computer"; else echo "FAIL the copy has the usual node identity"; exit 1; fi
want "its node key is in its own folder, owner-only" '^600 700$' "$(stat -c %a "$OSWARM/swarm/identity.pk8") $(stat -c %a "$OSWARM/swarm")"
if [ "$(swarm_listing)" = "$L_SWARM" ]; then echo "ok the usual swarm folder is byte for byte what it was"; else echo "FAIL the usual swarm folder changed"; exit 1; fi

# --- 6. Keeping the old folder: the copy's swarm folder is a link to the usual one -----------------------------------
mkdir "$W/linked"
ln -s "$UCFG" "$W/linked/peer-swarm"
start "NEXUS_SWARM_SETTINGS=$W/linked/peer-swarm/swarm.json"
want "a copy linked to the usual folder keeps the person's identity and consent" "^on $N_USUAL$" "$(swarm_is)"
want "and the saved hub key" '^saved$' "$(hub_key)"
stop

# --- 7. Empty, unusable and good values ------------------------------------------------------------------------------
start "NEXUS_SHARE_KEY_DIR=" "NEXUS_SWARM_SETTINGS=" "NEXUS_SHARE_HUB_KEY="
r="$(post $S "$(body lf tidy-lf 1.0.0)")"
want "runtime with an empty value packs" '^200$' "$(tail -1 <<< "$r")"
want "an empty value falls back to the usual key" "^$K_USUAL$" "$(field 'd["packed"]["publisher_key"]' "$r")"
want "an empty value falls back to the usual swarm folder" "^on $N_USUAL$" "$(swarm_is)"
want "an empty hub key variable counts as not set: the saved key is used" '^saved$' "$(hub_key)"
stop
start "NEXUS_SHARE_HUB_KEY=short"
want "an unusable hub key is refused, the saved one is not used instead" '^invalid$' "$(hub_key)"
stop
start "NEXUS_SHARE_HUB_KEY=$HUB_GIVEN"
want "a hub key from the environment counts before the saved one" '^environment$' "$(hub_key)"
if get /v1/nexus/swarm/share/hub/status | grep -q "$HUB_GIVEN\|$HUB_SAVED"; then echo "FAIL the status shows a hub key"; exit 1; fi
echo "ok the status never shows a hub key"
stop
if grep -rq "$HUB_GIVEN" "$UCFG"; then echo "FAIL the hub key from the environment was saved"; exit 1; fi
echo "ok the hub key from the environment is not written to disk"
# SECURITY: the runtime's log must not hold the path of a key file, the token or a hub key (CWE-532).
if grep -q "share-ed25519\|$NEXUS_MANAGEMENT_TOKEN\|$HUB_GIVEN\|$HUB_SAVED" "$W/log"; then echo "FAIL the log names the key file or holds a secret"; exit 1; fi
echo "ok the runtime log names no key file and holds no token and no hub key"

"$SHARE" --version
echo PASS
