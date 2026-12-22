#!/usr/bin/env bash
# CSH-44 / CSH-45 / CSH-59 gate: a real nexus-runtime grades listed adapters against the models in its models folder,
# reads a split model as one model, and serves the wider search filters (docs/features/community-sharing-hub.md,
# sections "Fit grades in the desktop" and "What counts as one model").
# Security references: CWE-20, CWE-22, CWE-59, CWE-306, CWE-345, CWE-352, CWE-400, CWE-667, CWE-732.
#
# Usage: [CSH_FIT_HUGE_MB=256] csh_fit_check.sh NEXUS_RUNTIME_BIN NEXUS_SHARE_BIN [REAL_GGUF [HIDDEN_SIZE]]
#        (debug builds are fine; with an optimised runtime set CSH_FIT_HUGE_MB=8192 or more, see step 3b)
#
# REAL_GGUF (optional): a real GGUF model file, or only its first megabytes (the header), for one more step that
# grades adapters against a real model's layer list. HIDDEN_SIZE is that model's attention width (default 896,
# Qwen2.5-0.5B). The file is only read.
#
# What it does, all in a private temp folder and on loopback port 18437 with a token made up for the run:
#   1. writes two tiny GGUF model headers (64x64 and 128x128 attention layers), one `.nexus` file the fit reader
#      cannot read, an `.nxu`-shaped adapter that names the first model's SHA-256, and a PEFT adapter;
#   2. packs both adapters with `nexus-share pack`, lists them with POST share/list;
#   3. checks GET share/fit (grades, order, reasons), POST share/fit (hash one model -> "exact", remembered in an
#      owner-only file) and the refusals;
#   3b. cuts a request off while a big (sparse) model file is being read, and checks that the next request is told
#      `busy`, that hashing works again once the job ends, and that the job's result was kept;
#   4. checks `search?fits=mine`, the other search filters and their refusals;
#   4b. adds a model split into two files, a lone part of another split model, a picture encoder and a link named like
#      a part, and checks that each is described as what it is (PC finding CSH-PC-3b: "it has fewer layers"); then the
#      no-models case;
#   5. (with REAL_GGUF) grades two adapters against a real model header.
# The model and adapter files are fixtures with made-up weights: this gate checks the routes, not model quality.
# Exit code 0 and a last line `PASS`: pass. The first failed check prints `FAIL <check>: <answer>` and exits 1.
#
# SECURITY checks: the routes need the management token (CWE-306) and refuse other origins (CWE-352); a model is
# named by a plain file name from the runtime's own list, so `../` and unknown names are refused (CWE-22); filter
# values are allow-listed (CWE-20); "fits my models" with no models gives nothing, never everything (fail closed);
# the remembered hashes file is owner-only (CWE-732); a client that disconnects cannot leave the one-job hashing
# lock taken (CWE-667, CWE-400).
set -euo pipefail

BIN="$1"
SHARE="$2"
W="$(mktemp -d)"
export HOME="$W/home" XDG_CONFIG_HOME="$W/home/.config"
mkdir -p "$HOME" "$W/models" "$W/later" "$W/src/nxu" "$W/src/peft" "$W/src/late" "$W/src/prompt"
# SECURITY: a random token for this run only; never printed.
NEXUS_MANAGEMENT_TOKEN="$(python3 -I -c 'import secrets;print(secrets.token_hex(32))')"
export NEXUS_MANAGEMENT_TOKEN
P=""
trap '[ -n "$P" ] && kill "$P" 2>/dev/null || true; rm -rf "$W"' EXIT

# --- 1. Fixtures (plain Python, standard library only) -------------------------------------------------------
python3 -I - "$W" <<'PY'
import hashlib, json, struct, sys
w = sys.argv[1]

def s(v):
    b = v.encode()
    return struct.pack("<Q", len(b)) + b

def gguf(kv, tensors):
    """A GGUF v3 header: string and u16 metadata and tensor shapes. The fit reader needs no tensor data."""
    o = b"GGUF" + struct.pack("<IQQ", 3, len(tensors), len(kv))
    for k, v in kv:
        o += s(k) + (struct.pack("<IH", 2, v) if isinstance(v, int) else struct.pack("<I", 8) + s(v))
    for name, dims in tensors:
        o += s(name) + struct.pack("<I", len(dims)) + b"".join(struct.pack("<Q", d) for d in dims)
        o += struct.pack("<IQ", 1, 0)
    return o + b"\0" * 64

def safetensors(tensors, meta=None):
    """A safetensors file with zero-filled F32 tensors."""
    head, data = {}, b""
    if meta:
        head["__metadata__"] = meta
    for name, shape in tensors:
        n = 4
        for d in shape:
            n *= d
        head[name] = {"dtype": "F32", "shape": shape, "data_offsets": [len(data), len(data) + n]}
        data += b"\0" * n
    h = json.dumps(head).encode()
    h += b" " * (-len(h) % 8)
    return struct.pack("<Q", len(h)) + h + data

small = gguf([("general.architecture", "qwen2"), ("general.name", "fit-small")], [("blk.0.attn_q.weight", [64, 64])])
big = gguf([("general.architecture", "qwen2"), ("general.name", "fit-big")], [("blk.0.attn_q.weight", [128, 128])])
open(f"{w}/models/fit-small.gguf", "wb").write(small)
open(f"{w}/models/fit-big.gguf", "wb").write(big + b"\0" * 4096)
open(f"{w}/models/fit-other.nexus", "wb").write(b"\x07" * 9000)

pair = [("model.layers.0.self_attn.q_proj.lora_A.weight", [8, 64]), ("model.layers.0.self_attn.q_proj.lora_B.weight", [64, 8])]
nxu = {"kind": "lora_delta", "alpha_milli": 16000,
       "base": {"sha256": hashlib.sha256(small).hexdigest(), "arch": "qwen2", "params": 4096}}
open(f"{w}/src/nxu/sql.nxu", "wb").write(safetensors(pair, {"nxu": json.dumps(nxu)}))
open(f"{w}/src/nxu/README.md", "w").write("# SQL adapter\n\nMade for fit-small.\n")
open(f"{w}/src/peft/adapter_model.safetensors", "wb").write(
    safetensors([("base_model.model." + n, sh) for n, sh in pair]))
open(f"{w}/src/peft/adapter_config.json", "w").write(json.dumps(
    {"peft_type": "LORA", "base_model_name_or_path": "example/fit-small", "r": 8, "lora_alpha": 16}))
open(f"{w}/src/peft/README.md", "w").write("# PEFT adapter\n\nNames no base file.\n")
open(f"{w}/src/prompt/README.md", "w").write("# A prompt\n\n" + "Be careful. " * 400)

# Step 4b: an adapter for block 1, and files that are not a whole model by themselves (moved into place later).
late = [(n.replace("layers.0.", "layers.1."), sh) for n, sh in pair]
open(f"{w}/src/late/adapter_model.safetensors", "wb").write(
    safetensors([("base_model.model." + n, sh) for n, sh in late]))
open(f"{w}/src/late/README.md", "w").write("# Adapter for block 1\n\nNames no base file.\n")

def part(no, count, tensors, kv=()):
    """One file of a split model: `split.no` counts from 0, only the first file has the model's own metadata."""
    return gguf([("split.no", no), ("split.count", count), *kv], tensors)

arch = [("general.architecture", "qwen2"), ("general.name", "fit-split")]
open(f"{w}/later/fit-split-00001-of-00002.gguf", "wb").write(part(0, 2, [("blk.0.attn_q.weight", [64, 64])], arch))
open(f"{w}/later/fit-split-00002-of-00002.gguf", "wb").write(part(1, 2, [("blk.1.attn_q.weight", [64, 64])]))
open(f"{w}/later/fit-lone-00002-of-00003.gguf", "wb").write(part(1, 3, [("blk.7.ffn_up.weight", [64, 64])]))
open(f"{w}/later/fit-mmproj.gguf", "wb").write(gguf(
    [("general.architecture", "clip"), ("clip.projector_type", "mlp")], [("v.blk.0.attn_q.weight", [64, 64])]))
PY

pack() { # pack DIR KIND NAME LICENCE -> prints the manifest path
  "$SHARE" pack "$W/src/$1" --out "$W/pkg/$3" --kind "$2" --name "$3" --version 1.0.0 --title "Fit $3" \
    --summary "Fixture for the fit gate." --licence "$4" --key-dir "$W/keys" > /dev/null
  echo "$W/pkg/$3/manifest.json"
}
M_NXU="$(pack nxu lora fit-nxu Apache-2.0)"
M_PEFT="$(pack peft lora fit-peft MIT)"
M_PROMPT="$(pack prompt prompt fit-prompt MIT)"
M_LATE="$(pack late lora fit-late Apache-2.0)"
cidof() { "$SHARE" verify "$(dirname "$1")" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["manifest_cid"])'; }
C_NXU="$(cidof "$M_NXU")"; C_PEFT="$(cidof "$M_PEFT")"; C_PROMPT="$(cidof "$M_PROMPT")"; C_LATE="$(cidof "$M_LATE")"

# --- 2. A real runtime ------------------------------------------------------------------------------------------
"$BIN" serve --models-dir "$W/models" --port 18437 > "$W/log" 2>&1 & P=$!
U=http://127.0.0.1:18437
for _ in $(seq 120); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
A=(-H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN")
get() { curl -s -w '\n%{http_code}' "${A[@]}" "$U$1"; }
post() { curl -s -w '\n%{http_code}' -X POST "${A[@]}" -H 'Content-Type: application/json' "${@:3}" -d "$2" "$U$1"; }
want() { local n="$1" pat="$2" out="$3"; if grep -qE "$pat" <<< "$out"; then echo "ok $n"; else echo "FAIL $n: $out"; exit 1; fi; }
# field EXPR JSON: prints a Python expression over the parsed answer `d` (the last line, the status code, is cut).
field() { python3 -I -c 'import json,sys; d=json.loads(sys.stdin.read().strip().rsplit("\n",1)[0]); print(eval(sys.argv[1]))' "$1" <<< "$2"; }

list_it() { want "listed $(basename "$(dirname "$1")")" '^200$' "$(post /v1/nexus/swarm/share/list "$(python3 -I -c 'import json,sys; print(json.dumps({"manifest": open(sys.argv[1]).read()}))' "$1")" | tail -1)"; }
for m in "$M_NXU" "$M_PEFT" "$M_PROMPT"; do list_it "$m"; done

# --- 3. Fit grades (CSH-44) -------------------------------------------------------------------------------------
F=/v1/nexus/swarm/share/fit
r="$(get "$F?cid=$C_NXU")"
want "fit answers 200" '^200$' "$(tail -1 <<< "$r")"
want "best grade first, then by name" "^\['fit-small', 'fit-other', 'fit-big'\]$" "$(field '[m["name"] for m in d["models"]]' "$r")"
want "matching layers are a compatible variant" "^\('compatible_variant', True, False, True\)$" "$(field '(d["models"][0]["grade"], d["models"][0]["one_click"], d["models"][0]["hashed"], d["models"][0]["hash_helps"])' "$r")"
want "other layer sizes are incompatible, with the reason" "^incompatible: layer blk.0.attn_q is 128x128 in the model but 64x64 in the adapter$" "$(field 'd["models"][2]["grade"] + ": " + d["models"][2]["reason"]' "$r")"
want "an unreadable model is listed as unknown format" "^\('unknown', True\)$" "$(field '(d["models"][1]["format"], d["models"][1]["hash_helps"])' "$r")"
want "the adapter's base is shown" "^\('nxu', 'qwen2', True\)$" "$(field '(d["adapter"]["format"], d["adapter"]["base"]["family"], len(d["adapter"]["base"]["sha256"]) == 64)' "$r")"
[ ! -e "$HOME/.nexus/swarm/share/model-hashes.json" ] && echo "ok looking at the fit hashes nothing"

r="$(post "$F" "{\"cid\":\"$C_NXU\",\"model\":\"fit-small.gguf\"}")"
want "exact after reading the file once" "^\('exact', True, True, False\)$" "$(field '(d["model"]["grade"], d["model"]["one_click"], d["model"]["hashed"], d["model"]["hash_helps"])' "$r")"
r="$(get "$F?cid=$C_NXU")"
want "the hash is remembered" "^\('fit-small', 'exact', True\)$" "$(field '(d["models"][0]["name"], d["models"][0]["grade"], d["models"][0]["hashed"])' "$r")"
H="$(find "$HOME" -name model-hashes.json)"
want "remembered hashes are owner-only" '^600$' "$(stat -c %a "$H")"
r="$(post "$F" "{\"cid\":\"$C_NXU\",\"model\":\"fit-other.nexus\"}")"
want "another file's hash does not make it the base" "^\('unknown', True, False\)$" "$(field '(d["model"]["grade"], d["model"]["hashed"], d["model"]["hash_helps"])' "$r")"
r="$(get "$F?cid=$C_PEFT")"
want "an adapter that names no base file never asks for hashing" "^\('compatible_variant', False\)$" "$(field '(d["models"][0]["grade"], any(m["hash_helps"] for m in d["models"]))' "$r")"

# Refusals.
want "a prompt is not an adapter" '^422$' "$(get "$F?cid=$C_PROMPT" | tail -1)"
want "a bad CID is refused" '^422$' "$(get "$F?cid=not-a-cid" | tail -1)"
want "an unlisted CID is not found" '^404$' "$(get "$F?cid=bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy" | tail -1)"
want "a path as model name is refused" 'bad_model' "$(post "$F" "{\"cid\":\"$C_NXU\",\"model\":\"../fit-small.gguf\"}")"
want "a model that is not installed is not found" 'no_such_model' "$(post "$F" "{\"cid\":\"$C_NXU\",\"model\":\"nope.gguf\"}")"
want "unknown body fields are refused" '^4(00|22)$' "$(post "$F" "{\"cid\":\"$C_NXU\",\"model\":\"fit-small.gguf\",\"path\":\"/etc/passwd\"}" | tail -1)"
want "no token refused (GET)" '^40[13]$' "$(curl -s -o /dev/null -w '%{http_code}' "$U$F?cid=$C_NXU")"
want "no token refused (POST)" '^40[13]$' "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d "{\"cid\":\"$C_NXU\",\"model\":\"fit-small.gguf\"}" "$U$F")"
want "cross-origin POST refused" '^403$' "$(post "$F" "{\"cid\":\"$C_NXU\",\"model\":\"fit-small.gguf\"}" -H 'Origin: https://evil.example' | tail -1)"

# --- 3b. The app goes away while a big model is read ----------------------------------------------------------------
# The hashing lock is held by the job, not by the request: a request that is cut off must not leave the lock taken
# (every later request would be told `busy` until the runtime restarts), and its work is still finished and kept.
# The file is sparse: it reads as zeros and takes no disk space. CSH_FIT_HUGE_MB sets its size in MiB; pick it so
# that reading takes clearly longer than the 0.3 s after which the request is cut off.
HUGE_MB="${CSH_FIT_HUGE_MB:-256}"
# SECURITY: the size is used in shell arithmetic, so digits only (CWE-20).
case "$HUGE_MB" in ''|*[!0-9]*) echo "FAIL CSH_FIT_HUGE_MB must be a number"; exit 1 ;; esac
truncate -s "$((HUGE_MB * 1048576))" "$W/models/fit-huge.nexus"
t0="$(date +%s)"
curl -s -o /dev/null --max-time 0.3 -X POST "${A[@]}" -H 'Content-Type: application/json' \
  -d "{\"cid\":\"$C_NXU\",\"model\":\"fit-huge.nexus\"}" "$U$F" || true
if ! grep -q '"busy"' <<< "$(post "$F" "{\"cid\":\"$C_NXU\",\"model\":\"fit-other.nexus\"}")"; then
  # Not a product fault: the file was read before the second request arrived, so the case was not exercised.
  echo "FAIL the big file was read in under 0.3 s; set CSH_FIT_HUGE_MB higher (an optimised build reads about 1 GiB a second)"
  exit 1
fi
echo "ok a second hashing job is told busy while the first one runs"
code=000
for _ in $(seq 600); do
  code="$(post "$F" "{\"cid\":\"$C_NXU\",\"model\":\"fit-other.nexus\"}" | tail -1)"
  [ "$code" = 200 ] && break
  sleep 1
done
want "hashing works again after the app left in the middle of a job" '^200$' "$code"
want "the job the app left was finished and its hash kept" "^True$" "$(field 'next(m["hashed"] for m in d["models"] if m["name"] == "fit-huge")' "$(get "$F?cid=$C_NXU")")"
echo "reading ${HUGE_MB} MiB took about $(( $(date +%s) - t0 )) s"
rm -f "$W/models/fit-huge.nexus"

# --- 4. Search filters (CSH-45) and "fits my models" ------------------------------------------------------------
S=/v1/nexus/swarm/share/search
names() { field 'sorted(l["name"] for l in d["listings"])' "$1"; }
want "plain search lists all three" "^\['fit-nxu', 'fit-peft', 'fit-prompt'\]$" "$(names "$(get "$S")")"
want "fits my models: the adapter made for an installed model" "^\['fit-nxu'\]$" "$(names "$(get "$S?fits=mine")")"
want "licence filter" "^\['fit-peft', 'fit-prompt'\]$" "$(names "$(get "$S?licence=MIT")")"
want "licence and kind" "^\['fit-peft'\]$" "$(names "$(get "$S?licence=MIT&kind=lora")")"
want "smallest first" "^True$" "$(field '[l["bytes"] for l in d["listings"]] == sorted(l["bytes"] for l in d["listings"]) and len(d["listings"]) == 3' "$(get "$S?sort=smallest")")"
want "size cap" "^\[\]$" "$(names "$(get "$S?max_bytes=10")")"
want "a score floor hides unscored listings" "^\[\]$" "$(names "$(get "$S?min_score=1")")"
KEY="$(field 'd["listings"][0]["publisher"]' "$(get "$S")")"
want "publisher filter" "^3$" "$(field 'len(d["listings"])' "$(get "$S?publisher=$KEY")")"
want "another publisher has nothing" "^0$" "$(field 'len(d["listings"])' "$(get "$S?publisher=$(printf 'ab%.0s' $(seq 32))")")"
for bad in 'sort=random()' 'licence=MIT%3B%20DROP%20TABLE%20items' 'min_score=1001' 'publisher=xyz' 'fits=all' 'fits=mine&kind=model' 'min_type_score=5' 'nope=1'; do
  want "refused: $bad" '^4(00|22)$' "$(get "$S?$bad" | tail -1)"
done

# --- 4b. Files that are not a whole model by themselves (CSH-59) -----------------------------------------------------
list_it "$M_LATE"
# says NAME JSON: "grade: reason" of one model of the answer.
says() { field "next(m['grade'] + ': ' + m['reason'] for m in d['models'] if m['name'] == '$1')" "$2"; }
r="$(get "$F?cid=$C_LATE")"
want "a model without the adapter's block says which blocks it has" "^incompatible: the model has no block 1 \(its last block is 0\); this adapter changes blk.1.attn_q$" "$(says fit-small "$r")"
cp "$W/later/fit-split-00002-of-00002.gguf" "$W/later/fit-lone-00002-of-00003.gguf" "$W/later/fit-mmproj.gguf" "$W/models/"
r="$(get "$F?cid=$C_LATE")"
want "a part whose first file is missing is described as a part" "^unknown: this model is split into 3 files and they are not all in its folder" "$(says fit-lone-00002-of-00003 "$r")"
want "a picture encoder is described as an encoder" "^incompatible: this file is the picture or sound encoder that goes with a model" "$(says fit-mmproj "$r")"
cp "$W/later/fit-split-00001-of-00002.gguf" "$W/models/"
r="$(get "$F?cid=$C_LATE")"
want "a split model is one row, named by its first file" "^\['fit-split-00001-of-00002.gguf'\]$" "$(field '[m["file"] for m in d["models"] if m["name"].startswith("fit-split")]' "$r")"
want "its size is that of all its files" "^$(($(stat -c %s "$W/later/fit-split-00001-of-00002.gguf") + $(stat -c %s "$W/later/fit-split-00002-of-00002.gguf")))$" "$(field 'next(m["bytes"] for m in d["models"] if m["name"].startswith("fit-split"))' "$r")"
want "a layer of its second file counts" "^compatible_variant: " "$(says fit-split-00001-of-00002 "$r")"
r="$(get "$F?cid=$C_NXU")"
want "no exact match is offered for a split model" "^\('compatible_variant', False\)$" "$(field 'next((m["grade"], m["hash_helps"]) for m in d["models"] if m["name"].startswith("fit-split"))' "$r")"
r="$(post "$F" "{\"cid\":\"$C_NXU\",\"model\":\"fit-split-00001-of-00002.gguf\"}")"
want "asking for it anyway hashes nothing and claims nothing" "^\('compatible_variant', False\)$" "$(field '(d["model"]["grade"], d["model"]["hashed"])' "$r")"
if grep -q "fit-split" "$H"; then echo "FAIL a file of a split model was remembered as a model"; exit 1; fi
echo "ok no hash of a part is remembered"
if grep -q "fewer layers" <<< "$(get "$F?cid=$C_LATE")$(get "$F?cid=$C_NXU")"; then echo "FAIL a reason still says fewer layers"; exit 1; fi
echo "ok no reason guesses that a file has fewer layers"
# SECURITY: a link named like the missing part must not lend its layers to the model (CWE-59, CWE-345).
rm "$W/models/fit-split-00002-of-00002.gguf"
ln -s "$W/later/fit-split-00002-of-00002.gguf" "$W/models/fit-split-00002-of-00002.gguf"
want "a link in place of a part does not complete the model" "^unknown: this model is split into 2 files" "$(says fit-split-00001-of-00002 "$(get "$F?cid=$C_LATE")")"
# The command-line tool reads the same rules.
want "nexus-share profile reads all files of a split model" "^\('whole', 2\)$" "$("$SHARE" profile "$W/later/fit-split-00002-of-00002.gguf" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print((d["role"], d["split_files"]))')"
want "nexus-share profile names an encoder" '^projector$' "$("$SHARE" profile "$W/later/fit-mmproj.gguf" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["role"])')"

# No models: "fits my models" gives nothing (never everything), and the fit list is empty.
rm -f "$W"/models/*
want "fits my models with no models gives nothing" "^\[\]$" "$(names "$(get "$S?fits=mine")")"
want "fit with no models is an empty list" "^0$" "$(field 'len(d["models"])' "$(get "$F?cid=$C_NXU")")"

# --- 5. Optional: a real model's header ---------------------------------------------------------------------------
if [ -n "${3:-}" ]; then
  DIM="${4:-896}"
  # SECURITY: the size is used in a file name and a Python call, so digits only (CWE-20).
  case "$DIM" in ''|*[!0-9]*) echo "FAIL hidden size must be a number"; exit 1 ;; esac
  cp -- "$3" "$W/models/real-model.gguf"
  mkdir -p "$W/src/real"
  python3 -I - "$W/src/real" "$DIM" <<'PY'
import json, struct, sys
out, dim = sys.argv[1], int(sys.argv[2])
head, data = {}, b""
for name, shape in [("base_model.model.model.layers.0.self_attn.q_proj.lora_A.weight", [8, dim]),
                    ("base_model.model.model.layers.0.self_attn.q_proj.lora_B.weight", [dim, 8])]:
    n = 4 * shape[0] * shape[1]
    head[name] = {"dtype": "F32", "shape": shape, "data_offsets": [len(data), len(data) + n]}
    data += b"\0" * n
h = json.dumps(head).encode()
h += b" " * (-len(h) % 8)
open(f"{out}/adapter_model.safetensors", "wb").write(struct.pack("<Q", len(h)) + h + data)
open(f"{out}/README.md", "w").write("# Adapter for a real model\n\nFixture weights.\n")
PY
  M_REAL="$(pack real lora fit-real MIT)"; C_REAL="$(cidof "$M_REAL")"
  list_it "$M_REAL"
  r="$(get "$F?cid=$C_REAL")"
  want "real model: header read (format and family)" "^\('real-model', 'gguf', True\)$" "$(field '(d["models"][0]["name"], d["models"][0]["format"], bool(d["models"][0]["family"]))' "$r")"
  want "real model: an adapter with its layer size fits" "^compatible_variant$" "$(field 'd["models"][0]["grade"]' "$r")"
  r="$(get "$F?cid=$C_PEFT")"
  want "real model: a 64x64 adapter does not fit, with the real size in the reason" "^incompatible: layer blk.0.attn_q is ${DIM}x${DIM} in the model but 64x64 in the adapter$" "$(field 'd["models"][0]["grade"] + ": " + d["models"][0]["reason"]' "$r")"
  echo "real model family: $(field 'd["models"][0]["family"]' "$r")"
fi
"$SHARE" --version
echo PASS
