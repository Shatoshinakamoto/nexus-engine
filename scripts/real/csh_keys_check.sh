#!/usr/bin/env bash
# CSH-PC-3b gate: a real nexus-runtime and the real `nexus-share` tool pack a skill that has Windows line endings,
# and the runtime keeps its publisher key in the folder it is told to use
# (docs/features/community-sharing-hub.md, sections "Skill files with Windows line endings" and "Where the
# publisher key is kept").
#
# Usage: csh_keys_check.sh NEXUS_RUNTIME_BIN NEXUS_SHARE_BIN        (debug builds are fine)
#
# Why it exists (PC findings 2026-12-22 on Windows 11, engine 5e7e037e5):
#   1. git on Windows checks text files out with CRLF line endings (core.autocrlf=true), and every such SKILL.md
#      was refused as `bad_skill`, in NEXUS Desktop, in the IDE and in `nexus-share pack`;
#   2. a NEXUS Desktop test copy with its own data folder (`--nexus-data-dir`) wrote its new signing key into the
#      person's usual `~/.nexus/share-keys`.
#
# What it does, all in a private temp folder and on loopback port 18438 with a token made up for the run:
#   1. writes one skill three times: with a byte order mark and CRLF line endings (as Windows tools save it), with
#      CRLF only (as git on Windows checks it out) and with LF, plus two broken CRLF skills;
#   2. makes "the key the person already has" with `nexus-share pack --key-dir ~/.nexus/share-keys`;
#   3. runtime with nothing set: packs the CRLF skills through POST share/pack; the package is signed with the
#      key the person already has, and the installed files equal the source files byte for byte;
#   4. `nexus-share pack` does the same; the CRLF and the LF skill get different addresses; the broken skills are
#      still refused;
#   5. runtime with NEXUS_SHARE_KEY_DIR (what NEXUS Desktop sets for a `--nexus-data-dir` copy): a new key is
#      made in that folder, owner-only, and the usual folder is byte for byte what it was;
#   6. runtime with an empty NEXUS_SHARE_KEY_DIR: the usual key is used again.
# The skills are fixtures: this gate checks the checks and the key folder, not what a skill does.
# Exit code 0 and a last line `PASS`: pass. The first failed check prints `FAIL <check>: <answer>` and exits 1.
#
# SECURITY checks: the signed bytes are the bytes on disk, never a "normalised" copy, so what the person reviewed
# is what is signed (CWE-345, CWE-353); a separate key folder is created owner-only with an owner-only key file
# (CWE-732) and is never mixed with the person's usual key (CWE-668, least surprise for a signing identity,
# NIST SP 800-57 key separation); a key folder can never be published, whichever folder it is (CWE-200, CWE-522).
# The private key is never printed: only SHA-256 digests of the key file are compared.
set -euo pipefail

BIN="$1"
SHARE="$2"
W="$(mktemp -d)"
export HOME="$W/home" XDG_CONFIG_HOME="$W/home/.config"
USUAL="$HOME/.nexus/share-keys"
OWN="$W/copy/share-keys"
mkdir -p "$HOME/work" "$W/models" "$W/out"
# SECURITY: a random token for this run only; never printed.
NEXUS_MANAGEMENT_TOKEN="$(python3 -I -c 'import secrets;print(secrets.token_hex(32))')"
export NEXUS_MANAGEMENT_TOKEN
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
cli_pack() { # cli_pack SRC OUT NAME KEYDIR [more options] -> prints the answer, or the error line
  "$SHARE" pack "$HOME/work/$1" --out "$W/out/$2" --kind skill --name "$3" --version 1.0.0 --title "Tidy notes" \
    --summary "Fixture for the key gate." --licence CC0-1.0 --key-dir "$4" "${@:5}" 2>&1 || true
}
# same_bytes SRC INSTALLED: every file of the source folder is in the installed folder with the same bytes.
same_bytes() { diff -r "$1" "$2" > /dev/null && cmp -s "$1/SKILL.md" "$2/SKILL.md"; }

# --- 2. The key the person already has ---------------------------------------------------------------------------
r="$("$SHARE" pack "$HOME/work/persona" --out "$W/out/persona" --kind prompt --name persona --version 1.0.0 \
  --title Persona --summary "Fixture." --licence CC0-1.0 --key-dir "$USUAL")"
K_USUAL="$(field 'd["publisher_key"]' "$r")"
want "the usual key exists" '^[0-9a-f]{64}$' "$K_USUAL"
D_USUAL="$(digest "$USUAL/share-ed25519.pk8")"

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
pkg() { find "$HOME/.config" -type d -name "$1" | head -1; }

unset NEXUS_SHARE_KEY_DIR
start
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

# --- 5. A runtime with its own key folder (what NEXUS Desktop sets for a --nexus-data-dir copy) --------------------
# The usual folder as it is now: the Ed25519 key from step 2 and the ML-DSA-65 key the hybrid pack of step 3 made.
L_USUAL="$(listing "$USUAL")"
want "the usual folder holds the two keys of the person" '^2$' "$(find "$USUAL" -type f | wc -l)"
start "NEXUS_SHARE_KEY_DIR=$OWN"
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
want "the copy's key folder cannot be published" 'source_not_allowed' "$(post $S "$(python3 -I -c 'import json,sys; print(json.dumps(dict(source=sys.argv[1],kind="prompt",name="keys",version="1.0.0",title="Keys",summary="No.",licence="CC0-1.0")))' "$OWN")")"
stop

# --- 6. An empty value means "not set" -----------------------------------------------------------------------------
start "NEXUS_SHARE_KEY_DIR="
r="$(post $S "$(body lf tidy-lf 1.0.0)")"
want "runtime with an empty value packs" '^200$' "$(tail -1 <<< "$r")"
want "an empty value falls back to the usual key" "^$K_USUAL$" "$(field 'd["packed"]["publisher_key"]' "$r")"
stop
# SECURITY: the runtime's log must not hold the path of a key file or the token (CWE-532).
if grep -q "share-ed25519\|$NEXUS_MANAGEMENT_TOKEN" "$W/log"; then echo "FAIL the log names the key file or holds the token"; exit 1; fi
echo "ok the runtime log names no key file and holds no token"

"$SHARE" --version
echo PASS
