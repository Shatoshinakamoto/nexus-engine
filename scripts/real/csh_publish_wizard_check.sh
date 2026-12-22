#!/usr/bin/env bash
# CSH-10 gate: a real nexus-runtime serves the publish wizard route (POST /v1/nexus/swarm/share/pack) with a
# management token. Usage: csh_publish_wizard_check.sh NEXUS_RUNTIME_BIN NEXUS_SHARE_BIN (debug builds are fine).
# Steps: review -> refused without consent -> pack -> verify with the CLI -> unsafe folders, no token, cross-origin.
# Everything happens in a private temp folder and on loopback port 18436; the token is made up for the run.
# SECURITY: checks that no found secret reaches the answer or the package (CWE-200), that the route needs the
# management token (CWE-862) and refuses other origins (CWE-352), and that IPFS starts off (CWE-1188).
set -euo pipefail
BIN="$1"; SHARE="$2"; W="$(mktemp -d)"; export HOME="$W/home" XDG_CONFIG_HOME="$W/home/.config"
mkdir -p "$HOME/work/skill" "$W/models"
printf -- '---\nname: demo\ndescription: Demo skill.\n---\nAsk a.b@example.org\n' > "$HOME/work/skill/SKILL.md"
printf 'gitlab: glpat-%s\n' "aB3dE5gH7jaB3dE5gH7j" > "$HOME/work/skill/notes.txt"
NEXUS_MANAGEMENT_TOKEN="$(python3 -I -c 'import secrets;print(secrets.token_hex(32))')"; export NEXUS_MANAGEMENT_TOKEN
"$BIN" serve --models-dir "$W/models" --port 18436 > "$W/log" 2>&1 & P=$!
trap 'kill $P 2>/dev/null || true; rm -rf "$W"' EXIT
U=http://127.0.0.1:18436
for _ in $(seq 60); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
call() { curl -s -w '\n%{http_code}' -X POST -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' "${@:3}" -d "$2" "$U$1"; }
body() { python3 -I -c 'import json,sys; b=dict(source=sys.argv[1],kind="skill",name="demo",version="1.0.0",title="Demo",summary="A demo.",licence="CC0-1.0"); b.update(json.loads(sys.argv[2])); print(json.dumps(b))' "$1" "$2"; }
S=/v1/nexus/swarm/share/pack; F="$HOME/work/skill"
want() { local n="$1" pat="$2" out="$3"; if grep -qE "$pat" <<< "$out"; then echo "ok $n"; else echo "FAIL $n: $out"; exit 1; fi; }
r="$(call $S "$(body "$F" '{"dry_run":true}')")"
want "review 200 with lines" '"line":5,"rule":"email"' "$r"; want "review finds the GitLab token" '"rule":"token"' "$r"
if grep -q 'glpat\|example.org' <<< "$r"; then echo "FAIL review leaks text"; exit 1; fi; echo "ok review holds no found text"
want "pack without consent refused" 'secrets_found:2' "$(call $S "$(body "$F" '{}')")"
r="$(call $S "$(body "$F" '{"apply_redaction":true,"hybrid":true}')")"; want "pack signed" '"package":"demo-1.0.0"' "$r"; want "hybrid" '"hybrid":true' "$r"
D="$(find "$HOME" -type d -name demo-1.0.0)"; want "verify with nexus-share" '"ok": true' "$("$SHARE" verify "$D" --require-pq)"
if grep -aq 'glpat\|example.org' "$D"/*; then echo "FAIL package holds the secret"; exit 1; fi; echo "ok package is clean"
want "second time refused" package_exists "$(call $S "$(body "$F" '{"apply_redaction":true}')")"
want "home refused" source_too_wide "$(call $S "$(body "$HOME" '{"version":"2.0.0"}')")"
want "root refused" source_too_wide "$(call $S "$(body / '{"version":"2.0.0"}')")"
want "keys refused" source_not_allowed "$(call $S "$(body "$HOME/.nexus/share-keys" '{"version":"2.0.0"}')")"
want "unknown field refused" '422|400' "$(call $S "$(body "$F" '{"key_dir":"/tmp"}')" | tail -1)"
want "cross-origin refused" '403' "$(call $S "$(body "$F" '{"dry_run":true}')" -H 'Origin: https://evil.example' | tail -1)"
want "no token refused" '401|403' "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d "$(body "$F" '{"dry_run":true}')" "$U$S")"
want "ipfs off by default" '"enabled":false' "$(curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" "$U/v1/nexus/swarm/share/ipfs/status")"
want "ipfs switch saved" '200' "$(call /v1/nexus/swarm/settings '{"share_ipfs":true}' | tail -1)"
want "ipfs on after the switch" '"enabled":true' "$(curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" "$U/v1/nexus/swarm/share/ipfs/status")"
"$SHARE" --version
echo PASS
