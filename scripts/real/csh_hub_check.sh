#!/usr/bin/env bash
# CSH-10 / CSH-18 / CSH-43 / CSH-49 / CSH-50 / CSH-51 / CSH-52 / CSH-53 / CSH-54 / CSH-55 / CSH-57 gate: two real nexus-runtime processes share a package through a real P2P-AI gateway hub.
# Usage: csh_hub_check.sh NEXUS_RUNTIME_BIN P2P_GATEWAY_BIN [NEXUS_BIN]
#   P2P_GATEWAY_BIN: built from nexus-p2p-network, `go build -o gateway ./cmd/gateway` in P2P-AI-Gateways/Go.
#   NEXUS_BIN: the `nexus` program; with it the terminal commands for people and availability are checked too.
# Steps: computer A signs a package (its secret removed), lists it on the hub and uploads the files. Computer B, with
#   the peer swarm off, pulls the hub's listings, finds the package in its own search, downloads the hub's copy and
#   installs it. Then a stand-in for the federation master (a static file server and an Ed25519 key made by openssl)
#   withdraws the package: B drops the listing and refuses to download it again.
#   In between (CSH-54/57) B trusts A's key and is told about the new items; (CSH-50) B uses the skill and votes on it,
#   and A sees the vote; (CSH-43) A lists a real signed embodied pack that is also in the hub's embodied commons, a
#   second person reports replays, and B's search shows the commons' score and takes no vote for the pack. (CSH-51/52) Both turn their community
#   swarm on (no outside servers, no LAN), promise to keep the skill, count each other's promises, and set the space.
#   (CSH-53) A makes a collection from a listed item; (CSH-55) B reports the item, and the report goes to the master only;
#   (CSH-49) the list of installed models for "works with" needs the token.
# Everything runs in a private temp folder on loopback ports 18441-18444; all keys are made up for the run.
# SECURITY: checks that the routes need the management token (CWE-306) and refuse other origins (CWE-352), that
#   Offline Mode blocks every transfer (NIST SC-7), that a private-network hub address is refused (CWE-918), that the
#   access key is stored owner-only and never returned (CWE-522, CWE-732), that a wrong key fails cleanly, and that a
#   revocation list signed by another key changes nothing (CWE-347), that nobody votes for an item that was not used
#   or for the own item (OWASP API6), that the public vote holds no path or model name of this computer (CWE-359), and
#   that changed files are never shared under the publisher's signature (CWE-345).
set -euo pipefail
BIN="$1"; GW="$2"; CLI="${3:-}"; W="$(mktemp -d)"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
# A real pack, signed once for the tests of both repositories (no private data; the key was thrown away).
PACK="$REPO/crates/nexus-embodb/testdata/pack-v2-vector.json"
ADMIN="$(python3 -I -c 'import secrets;print(secrets.token_hex(16))')"
TOKEN="$(python3 -I -c 'import secrets;print(secrets.token_hex(32))')"
PIDS=()
trap 'for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$W"' EXIT
HUB=http://127.0.0.1:18441; MASTER=http://127.0.0.1:18442; A=http://127.0.0.1:18443; B=http://127.0.0.1:18444
want() { local n="$1" pat="$2" out="$3"; if grep -qE "$pat" <<< "$out"; then echo "ok $n"; else echo "FAIL $n: ${out:0:600}"; exit 1; fi; }
up() { for _ in $(seq 120); do curl -s -o /dev/null "$1" && return 0; sleep 0.5; done; echo "FAIL $1 did not start"; exit 1; }

# The master stand-in: one signing key, one static file.
mkdir -p "$W/master/v1/hub" "$W/gw"
openssl genpkey -algorithm ed25519 -out "$W/master.pem" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$W/other.pem" 2>/dev/null
PUB="$(openssl pkey -in "$W/master.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n')"
revoke() { # revoke KEYFILE CID...: writes the signed list the master would serve
  python3 -I - "$W" "$@" <<'PY'
import json, subprocess, sys, time
w, key, cids = sys.argv[1], sys.argv[2], sys.argv[3:]
lst = json.dumps({"cids": cids, "issued_at": int(time.time() * 1000), "publishers": [], "v": 1}, separators=(",", ":"))
open(w + "/msg", "w").write("NEXUS-SHARE-HUB-REVOCATIONS-V1\n" + lst)
sig = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", w + "/msg"], check=True, capture_output=True).stdout
open(w + "/master/v1/hub/revocations", "w").write(json.dumps({"list": lst, "sig": sig.hex()}))
PY
}
(cd "$W/master" && exec python3 -I -m http.server 18442 --bind 127.0.0.1 >/dev/null 2>&1) & PIDS+=($!)
GATEWAY_ADMIN_KEY="$ADMIN" GATEWAY_LISTEN=127.0.0.1:18441 GATEWAY_HUB=on GATEWAY_HUB_DIR="$W/gw/hub" \
  GATEWAY_HUB_MIRROR=on GATEWAY_EMBODIED_COMMONS=on "$GW" > "$W/gw.log" 2>&1 & PIDS+=($!)
up "$HUB/health"
# A reader key without admin rights, made the way an operator makes one.
READER="$(curl -s -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d '{"name":"reader"}' "$HUB/v1/admin/keys" \
  | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get("key") or d.get("api_key") or d.get("secret") or "")')"
want "the hub made a reader key" '^.{16,}$' "$READER"

start() { # start HOME PORT
  mkdir -p "$1/models"
  # The swarm stays off until CSH-51 below; when it is on, it asks no outside server and does not listen on the LAN.
  HOME="$1" XDG_CONFIG_HOME="$1/.config" "$BIN" swarm set lan_listen off > /dev/null
  python3 -I - "$(find "$1" -name swarm.json)" <<'PY'
import json, sys
s = json.load(open(sys.argv[1])); s["stun_servers"] = []
json.dump(s, open(sys.argv[1], "w"))
PY
  HOME="$1" XDG_CONFIG_HOME="$1/.config" NEXUS_MANAGEMENT_TOKEN="$TOKEN" "$BIN" serve --models-dir "$1/models" --port "$2" > "$1/log" 2>&1 & PIDS+=($!)
}
start "$W/a" 18443; start "$W/b" 18444; up "$A/health"; up "$B/health"
post() { curl -s -w '\n%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "${@:3}" -d "$2" "$1"; }
get() { curl -s -H "Authorization: Bearer $TOKEN" "$1"; }
settle() { # settle BASE: waits for the running hub job, prints the status
  for _ in $(seq 240); do s="$(get "$1/v1/nexus/swarm/share/hub/status")"; grep -q '"state":"running"' <<< "$s" || { echo "$s"; return 0; }; sleep 0.25; done
  echo "FAIL job did not end: $s"; exit 1
}
P=/v1/nexus/swarm/share
hubset() { python3 -I -c 'import json,sys; print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))' "$@"; }

# Shipping state: Offline Mode is on, so nothing can be sent yet.
want "saving a hub works offline" '200$' "$(post "$A$P/hub/settings" "$(hubset url "$HUB" access_key "$ADMIN")")"
want "offline mode blocks a sync" 'offline mode is on' "$(post "$A$P/hub/sync" '{}')"
for u in "$A" "$B"; do post "$u/v1/nexus/offline" '{"offline_mode":false}' > /dev/null; done
want "no token refused" '401|403' "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' "$A$P/hub/sync")"
want "status needs the token" '401|403' "$(curl -s -o /dev/null -w '%{http_code}' "$A$P/hub/status")"
want "cross-origin refused" '403$' "$(post "$A$P/hub/sync" '{}' -H 'Origin: https://evil.example')"
want "private-network hub refused" 'bad_hub_url' "$(post "$B$P/hub/settings" "$(hubset url http://192.168.1.10:8080)")"
want "cloud metadata address refused" 'bad_hub_url' "$(post "$B$P/hub/settings" "$(hubset url https://169.254.169.254)")"
want "unknown field refused" '4[02]2$' "$(post "$B$P/hub/settings" '{"url":"https://hub.example.org","swarm_dir":"/tmp"}')"
s="$(get "$A$P/hub/status")"; want "status shows the hub" '"access_key":"saved"' "$s"
if grep -q "$ADMIN" <<< "$s"; then echo "FAIL the status holds the access key"; exit 1; fi; echo "ok status holds no key"
F="$(find "$W/a" -name hub.json)"; want "hub.json is owner-only" '^600$' "$(stat -c %a "$F")"

# A: sign a package (one secret inside), list it and upload the files.
mkdir -p "$W/a/work/skill"
printf -- '---\nname: hub-demo\ndescription: Demo skill.\n---\nUse it well.\n' > "$W/a/work/skill/SKILL.md"
printf 'gitlab: glpat-%s\n' "aB3dE5gH7jaB3dE5gH7j" > "$W/a/work/skill/notes.txt"
pack='{"source":"'"$W"'/a/work/skill","kind":"skill","name":"hub-demo","version":"1.0.0","title":"Hub demo","summary":"A demo skill for the hub check.","licence":"CC0-1.0","apply_redaction":true}'
r="$(post "$A$P/pack" "$pack")"; want "A signed the package" '"package":"hub-demo-1.0.0"' "$r"
CID="$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1].rsplit("\n",1)[0])["packed"]["manifest_cid"])' "$r")"
want "A starts the publish" '202$' "$(post "$A$P/hub/publish" '{"package":"hub-demo-1.0.0","files":true}')"
want "A listed it and the hub holds the files" '"listed":true,"manifest_cid":"'"$CID"'","mirrored":true' "$(settle "$A")"
want "the hub lists it as mirrored" '"mirrored":true' "$(curl -s -H "Authorization: Bearer $READER" "$HUB/v1/hub/listings/$CID")"

# CSH-43: a real pack goes to the hub's commons and, as a package of kind embodied-pack, to its listings.
commons() { curl -s -w '\n%{http_code}' -X POST -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -d "$3" "$HUB$2"; }
python3 -I - "$PACK" "$W/a/work/pack" <<'PY'
import json, os, sys
d = json.load(open(sys.argv[1]))
pack = d.get("pack", d)  # the test vector may wrap the pack
os.makedirs(sys.argv[2])
open(sys.argv[2] + "/demo.json", "w").write(pack if isinstance(pack, str) else json.dumps(pack))
PY
r="$(commons "$ADMIN" /v1/embodied/packs "$(python3 -I -c 'import json,sys; print(json.dumps({"pack": json.load(open(sys.argv[1])), "app_version": "1.0"}))' "$W/a/work/pack/demo.json")")"
want "the commons checked and took the pack" '201$' "$r"
PK="$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1].rsplit("\n",1)[0])["id"])' "$r")"
want "a second person reports replays" '"score"|20[01]$' "$(commons "$READER" "/v1/embodied/packs/$PK/replays" '{"app_version":"1.0","ok":9,"fail":1}')"
r="$(post "$A$P/pack" '{"source":"'"$W"'/a/work/pack","kind":"embodied-pack","name":"demo-pack","version":"1.0.0","title":"Demo pack","summary":"A signed embodied pack.","licence":"CC0-1.0"}')"
want "A signed the pack's package" '"package":"demo-pack-1.0.0"' "$r"
CPACK="$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1].rsplit("\n",1)[0])["packed"]["manifest_cid"])' "$r")"
sleep 2.1 # the hub takes one listing per 2 seconds from a key
post "$A$P/hub/publish" '{"package":"demo-pack-1.0.0","files":true}' > /dev/null
want "A listed the pack" '"listed":true,"manifest_cid":"'"$CPACK"'"' "$(settle "$A")"
AMAN="$(find "$W/a" -path '*packages/hub-demo-1.0.0/manifest.json')"
APUB="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["sig"]["public_key"])' "$AMAN")"
python3 -I -c 'import json,sys; print(json.dumps({"manifest": open(sys.argv[1]).read()}))' "$AMAN" > "$W/own.json"
want "A lists the own item too" '200$' "$(post "$A$P/list" "@$W/own.json")"
want "A's publisher key" '^[0-9a-f]{64}$' "$APUB"

# B: wrong key first, then the reader key and the master.
post "$B$P/hub/settings" "$(hubset url "$HUB" access_key wrong-key-12345678)" > /dev/null
post "$B$P/hub/sync" '{}' > /dev/null
want "a wrong key fails cleanly" '"state":"failed".*|"error":"hub_refused:401' "$(settle "$B")"
want "B saves the hub and the master" '200$' "$(post "$B$P/hub/settings" "$(hubset url "$HUB" access_key "$READER" revocations_url "$MASTER" revocations_key "$PUB")")"
want "B has nothing listed yet" '"listings":\[\]' "$(get "$B$P/search?q=hub")"
# CSH-54: B trusts A's key before anything of it is listed here, so both items are new afterwards.
want "a wrong key is no publisher" 'bad_key' "$(post "$B$P/publishers" '{"key":"../x","action":"trust"}')"
want "B trusts A's key" '"new_total":0' "$(post "$B$P/publishers" '{"key":"'"$APUB"'","action":"trust","name":"Computer A"}')"
sleep 1.1 # the list counts in whole seconds
post "$B$P/hub/sync" '{}' > /dev/null; s="$(settle "$B")"
want "B got the listings" '"added":2' "$s"; want "B says the master has no list yet" 'revocations_error":"hub_refused:404' "$s"
want "B finds it in its own search, swarm off" '"name":"hub-demo".*"running":false|"running":false.*"name":"hub-demo"' "$(get "$B$P/search?q=demo")"
get "$B$P/manifest?cid=$CID" | python3 -I -c 'import json,sys; print(json.dumps({"manifest": json.load(sys.stdin)["manifest"]}))' > "$W/m.json"
want "B starts the download" '202$' "$(post "$B$P/hub/fetch" "@$W/m.json")"
want "B installed the hub's copy" '"job":"fetch".*"state":"done"|"state":"done".*"job":"fetch"' "$(settle "$B")"
I="$(find "$W/b" -type d -path "*installed/$CID")"
want "the installed skill is the signed one" 'Use it well' "$(cat "$I/SKILL.md")"
if grep -rq 'glpat' "$I"; then echo "FAIL the secret reached B"; exit 1; fi; echo "ok the secret did not travel"

# CSH-54/57: what B knows about A.
want "B is told about two new items" '"new_total":2' "$(get "$B$P/publishers")"
want "only trusted publishers finds them" '"name":"hub-demo"' "$(get "$B$P/search?q=demo&trusted=true")"
want "both filters together are refused" 'bad_publisher' "$(get "$B$P/search?trusted=true&publisher=$APUB")"
s="$(get "$B$P/publisher?key=$APUB")"
want "the page of the key counts its items" '"items":2' "$s"; want "the page shows B's label" '"name":"Computer A"' "$s"; want "the key is not withdrawn" '"withdrawn":false' "$s"
want "seen items are not new" '"new_total":0' "$(post "$B$P/publishers" '{"key":"'"$APUB"'","action":"seen"}')"
want "the list is owner-only" '^600$' "$(stat -c %a "$(find "$W/b" -name publishers.json)")"

# CSH-43: the pack shows the commons' replays and takes no vote.
want "B's search shows the commons' votes for the pack" '"commons":\{[^}]*"ok_votes":1' "$(get "$B$P/search?kind=embodied-pack")"
want "a pack takes no vote" 'scored_by_replays' "$(post "$B$P/vote" '{"cid":"'"$CPACK"'","works":true}')"

# CSH-50: a vote needs a use, names only what was used, and reaches everybody else through the hub.
want "no vote before the item was used" 'not_used_here' "$(post "$B$P/vote" '{"cid":"'"$CID"'","works":true}')"
want "B uses the skill" '202$' "$(post "$B$P/use" "@$W/m.json")"
for _ in $(seq 80); do s="$(get "$B$P/installed")"; grep -q '"state":"running"' <<< "$s" || break; sleep 0.25; done
want "the skill is in use" '"state":"done"' "$s"
want "a model that was not used is refused" 'bad_with' "$(post "$B$P/vote" '{"cid":"'"$CID"'","works":true,"with":"sha256:'"$(printf 'a%.0s' $(seq 64))"'"}')"
want "a vote needs the token" '401|403' "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' "$B$P/vote")"
want "a vote from another origin is refused" '403$' "$(post "$B$P/vote" '{"cid":"'"$CID"'","works":true}' -H 'Origin: https://evil.example')"
want "B's vote is counted" '"works":1' "$(post "$B$P/vote" '{"cid":"'"$CID"'","works":true,"note":"Used on a test machine."}')"
want "a new vote replaces it" '"broken":1,"works":0|"works":0,"broken":1' "$(sleep 1.1; post "$B$P/vote" '{"cid":"'"$CID"'","works":false}')"
want "A sees B's vote" '"broken":1' "$(post "$A$P/votes" '{"cid":"'"$CID"'"}')"
want "A cannot vote for the own item" 'own_item' "$(get "$A$P/votes?cid=$CID")"
s="$(curl -s -H "Authorization: Bearer $READER" "$HUB/v1/hub/listings/$CID/votes")"
want "the hub holds the signed vote" 'nexus-share-vote-v1' "$s"
if grep -q "$W\|/home/" <<< "$s"; then echo "FAIL a vote holds a path"; exit 1; fi; echo "ok the public vote holds no path"
want "votes.json is owner-only" '^600$' "$(stat -c %a "$(find "$W/b" -name votes.json)")"

# CSH-51/52: keeping the skill available. Nothing is promised while the community swarm is off.
K='{"cid":"'"$CID"'","days":14,"announce":true}'
want "nothing is kept by itself" '"items":\[\]' "$(get "$B$P/keep")"
want "no promise while the swarm is off" 'sharing_off' "$(post "$B$P/keep" "$K")"
want "nobody keeps it yet" '"providers":0' "$(post "$B$P/keepers" '{"cid":"'"$CID"'"}')"
for u in "$A" "$B"; do
  c="$(get "$u/v1/nexus/swarm/settings" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["consent"]["version"])')"
  want "the community swarm is switched on" '200$' "$(post "$u/v1/nexus/swarm/settings" '{"enabled":true,"accept_consent":'"$c"',"share_community":true}')"
  for _ in $(seq 40); do grep -q '"running":true' <<< "$(get "$u$P/keep")" && break; sleep 0.25; done
done
want "keeping needs the token" '401|403' "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d "$K" "$B$P/keep")"
want "the list needs the token" '401|403' "$(curl -s -o /dev/null -w '%{http_code}' "$B$P/keep")"
want "keeping from another origin is refused" '403$' "$(post "$B$P/keep" "$K" -H 'Origin: https://evil.example')"
want "31 days are refused" 'bad_days' "$(post "$B$P/keep" '{"cid":"'"$CID"'","days":31,"announce":false}')"
cp "$I/SKILL.md" "$W/skill.md"; echo changed >> "$I/SKILL.md"
want "a changed copy is not shared" 'files_changed' "$(post "$B$P/keep" "$K")"
want "and is not promised" '"items":\[\]' "$(get "$B$P/keep")"
cat "$W/skill.md" > "$I/SKILL.md"
s="$(post "$B$P/keep" "$K")"
want "B keeps the skill and the hub knows" '"announced":true.*"held":true.*200$|"held":true.*"announced":true' "$(tr -d '\n' <<< "$s")"
want "A sees that one key keeps it, not its publisher" '"providers":1,"publisher_online":false' "$(post "$A$P/keepers" '{"cid":"'"$CID"'"}')"
want "A keeps its own item too" '"announced":true' "$(post "$A$P/keep" "$K")"
want "B counts both, with the publisher" '"providers":2,"publisher_online":true' "$(post "$B$P/keepers" '{"cid":"'"$CID"'"}')"
s="$(curl -s -H "Authorization: Bearer $READER" "$HUB/v1/hub/listings/$CID/leases")"
want "the hub holds the signed promises" 'nexus-share-lease-v1' "$s"
if grep -qE "$W|/home/|127\.0\.0\.1|node_key" <<< "$s"; then echo "FAIL a promise holds an address or a path"; exit 1; fi; echo "ok a promise holds no address and no path"
# The list of items that too few people keep, and help by itself. The hub learns no item name from the question.
want "B's kept item is not asked for again" '"items":\[\]' "$(post "$B$P/needed" '{}')"
want "the list needs an empty body" '422$|400$' "$(post "$B$P/needed" '{"cid":"x"}')"
want "items in need need the token" '401|403' "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' "$B$P/needed")"
want "help is off by itself" '"help":false' "$(get "$B$P/keep")"
want "keep.json is owner-only" '^600$' "$(stat -c %a "$(find "$W/b" -name keep.json)")"
want "no space of 0 GB" 'bad_cap' "$(post "$B$P/space" '{"cap_gb":0}')"
want "the space is saved" '"cap_gb":3' "$(post "$B$P/space" '{"cap_gb":3}')"
want "the store uses it" '"store_cap":3000000000' "$(get "$B$P/status")"
want "B stops keeping it" '"items":\[\]' "$(post "$B$P/keep/stop" '{"cid":"'"$CID"'"}')"
want "it cannot be stopped twice" 'not_kept' "$(post "$B$P/keep/stop" '{"cid":"'"$CID"'"}')"
want "now B sees that the item needs keepers" '"cid":"'"$CID"'"' "$(post "$B$P/needed" '{}')"
want "help needs a yes or no" '422$|400$' "$(post "$B$P/keep/help" '{"on":"yes"}')"
want "B lets its computer help" '"help":true' "$(post "$B$P/keep/help" '{"on":true}')"
for _ in $(seq 80); do grep -q '"helped_at":[0-9]' <<< "$(get "$B$P/keep")" && break; sleep 0.5; done; sleep 2
want "help does not undo what the person stopped" '"items":\[\]' "$(get "$B$P/keep")"
post "$B$P/keep" '{"cid":"'"$CID"'","days":1,"announce":false}' > /dev/null
want "B helps again after keeping it by hand" '"help":true' "$(post "$B$P/keep/help" '{"on":true}')"
for _ in $(seq 80); do grep -q '"auto":true' <<< "$(get "$B$P/keep")" && break; sleep 0.5; done
want "the ending promise is made again by itself, and the hub knows" '"announced":true,"auto":true|"auto":true.*"announced":true' "$(get "$B$P/keep")"
want "help is switched off" '"help":false' "$(post "$B$P/keep/help" '{"on":false}')"
want "B stops keeping it for good" '"items":\[\]' "$(post "$B$P/keep/stop" '{"cid":"'"$CID"'"}')"

# The terminal commands `nexus share trust, works, keep, report, ...` against computer B.
if [ -n "$CLI" ]; then
  # nx ARG...: one command with B's token; prints both outputs and the exit code on a last line.
  nx() { local rc=0; NEXUS_API_KEY="$TOKEN" "$CLI" share "$@" --runtime "$B" 2>&1 || rc=$?; echo "exit $rc"; }
  want "terminal: the trusted publisher" '"name":"Computer A"' "$(nx publishers)"
  want "terminal: a new name for it" '"name":"Ada"' "$(nx trust "$APUB" --name Ada)"
  want "terminal: the page of the key" '"items":2' "$(nx publisher "$APUB")"
  want "terminal: it is forgotten" '"trusted":\[\]' "$(nx forget "$APUB")"
  want "terminal: what was used and voted" '"broken":1' "$(nx tried "$CID" --ask-hub)"
  # SECURITY: without --yes the hub keeps the old vote (CWE-862).
  want "terminal: a vote without a yes is only shown" 'nothing was sent.*it worked.*my note' "$(nx works "$CID" --note 'my note' | tr '\n' ' ')"
  want "terminal: and it is a usage error" '^exit 2$' "$(nx works "$CID" | tail -n 1)"
  want "terminal: the hub still has the old vote" '"broken":1' "$(nx tried "$CID" --ask-hub)"
  want "terminal: with a yes it is counted" '"works":1' "$(nx works "$CID" --note 'my note' --yes)"
  want "terminal: an item in need" "$CID" "$(nx needed)"
  want "terminal: a public promise needs a yes" 'nothing was sent.*3 days' "$(nx keep "$CID" --days 3 --announce | tr '\n' ' ')"
  want "terminal: nothing was promised" '"items":\[\]' "$(nx kept)"
  want "terminal: a promise for this computer only" '"announced":false' "$(nx keep "$CID" --days 3)"
  want "terminal: it is kept" "$CID" "$(nx kept)"
  want "terminal: who else keeps it" '"providers":' "$(nx keepers "$CID")"
  want "terminal: the promise ends" '"items":\[\]' "$(nx unkeep "$CID")"
  want "terminal: scores by hardware" '"ok":true' "$(nx hardware "$CID")"
  want "terminal: a report is shown first" 'nothing was sent.*spam' "$(nx report "$CID" --reason spam | tr '\n' ' ')"
  want "terminal: a report goes to the master" 'hub_refused:501' "$(nx report "$CID" --reason spam --yes)"
  want "terminal: a refusal is exit code 1" '^exit 1$' "$(nx unkeep "$CID" | tail -n 1)"
fi

# CSH-53: a collection is made from listed items only and holds no other collection. CSH-49: a read that names models.
col() { printf '{"kind":"collection","items":["%s"],"name":"kit","version":"%s","title":"Kit","summary":"A kit.","licence":"CC0-1.0"}' "$1" "$2"; }
want "an unknown item cannot be collected" 'not_listed' "$(post "$A$P/pack" "$(col bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy 1.0.0)")"
r="$(post "$A$P/pack" "$(col "$CID Start here." 1.0.0)")"; want "A made a collection" '"package":"kit-1.0.0"' "$r"
KIT="$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1].rsplit("\n",1)[0])["packed"]["manifest_cid"])' "$r")"
want "the working folder is gone" '^0$' "$(find "$W/a" -name '.use-*' | wc -l)"
python3 -I -c 'import json,sys; print(json.dumps({"manifest": open(sys.argv[1]).read()}))' "$(find "$W/a" -path '*packages/kit-1.0.0/manifest.json')" > "$W/kit.json"
want "it is listed" '"result":"new"' "$(post "$A$P/list" "@$W/kit.json")"
want "a collection holds no other one" 'collection_in_collection' "$(post "$A$P/pack" "$(col "$KIT" 2.0.0)")"
want "its list is read only after it was fetched" 'not_here' "$(get "$A$P/collection?cid=$KIT")"
want "a skill is no collection" 'not_a_collection' "$(get "$A$P/collection?cid=$CID")"
want "what goes with an item is answered" '"listings":\[' "$(get "$B$P/related?cid=$CID")"
for x in "collection?cid=$KIT" related; do
  want "$x needs the token" '401|403' "$(curl -s -o /dev/null -w '%{http_code}' "$A$P/$x")"
done
# CSH-55: the stand-in master takes no POST, so its refusal shows that the report went there and not to the hub.
want "an unknown reason is refused" 'bad_reason' "$(post "$B$P/report" '{"cid":"'"$CID"'","reason":"boring","note":""}')"
want "a report goes to the master" 'hub_refused:501' "$(post "$B$P/report" '{"cid":"'"$CID"'","reason":"malware","note":"Test."}')"
want "a report from another origin is refused" '403$' "$(post "$B$P/report" '{"cid":"'"$CID"'","reason":"malware","note":""}' -H 'Origin: https://evil.example')"

want "a reader key cannot upload files" 'mirror_error":"hub_refused:403' "$(mkdir -p "$(dirname "$I")/../packages" && cp -r "$(find "$W/a" -type d -path '*packages/hub-demo-1.0.0')" "$(dirname "$I")/../packages/" && post "$B$P/hub/publish" '{"package":"hub-demo-1.0.0","files":true}' > /dev/null && settle "$B")"

# The master withdraws the package. A list signed by another key is ignored; the real one is obeyed.
revoke "$W/other.pem" "$CID"
post "$B$P/hub/sync" '{}' > /dev/null
want "a list signed by another key changes nothing" 'revocations_error":"revocations_signature' "$(settle "$B")"
want "the listing is still there" '"name":"hub-demo"' "$(get "$B$P/search?q=demo")"
revoke "$W/master.pem" "$CID"
post "$B$P/hub/sync" '{}' > /dev/null
want "the master's list removes the listing" '"revoked":1' "$(settle "$B")"
want "B's search no longer shows it" '"listings":\[\]' "$(get "$B$P/search?q=hub")"
want "a withdrawn item cannot be kept" 'withdrawn' "$(post "$B$P/keep" "$K")"
want "a withdrawn item takes no vote" 'withdrawn|revoked' "$(post "$B$P/vote" '{"cid":"'"$CID"'","works":true}')"
want "B refuses to download it again" 'revoked' "$(post "$B$P/hub/fetch" "@$W/m.json")"
want "B refuses to list it again" 'revoked' "$(post "$B$P/list" "@$W/m.json")"
want "B tells the person the installed copy was withdrawn" '"revoked_installed":\["'"$CID"'"\]' "$(get "$B$P/hub/status")"
want "removing the hub forgets it" '"set":false' "$(post "$B$P/hub/settings" '{"url":""}' > /dev/null; get "$B$P/hub/status")"
if grep -q "$READER\|$ADMIN" "$W/a/log" "$W/b/log"; then echo "FAIL an access key is in a runtime log"; exit 1; fi; echo "ok no access key in the runtime logs"
echo PASS
