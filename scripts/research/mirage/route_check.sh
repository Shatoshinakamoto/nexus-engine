#!/usr/bin/env bash
# =============================================================================
# File: scripts/research/mirage/route_check.sh
# Purpose: Live check of POST /v1/nexus/vision/mirage on a loopback runtime server: native answer with masks,
#          official engine off by default (403), opt-in "both" still returns the native answer, and refusals for a
#          bad model name, a bad threshold, an unknown field and a non-image. Research/test tool; not shipped.
# Inputs:  MODELS_DIR (folder holding a real `mirage/` model folder), PICTURE (PNG), BIN (nexus-runtime binary).
# Security: binds 127.0.0.1 only; no shell built from input; temp request files via mktemp, removed on exit.
# Exit:    0 all checks pass, 1 any check fails.
# =============================================================================
set -euo pipefail
BIN="${BIN:-target/release/nexus-runtime}"; MODELS_DIR="${MODELS_DIR:?}"; PICTURE="${PICTURE:?}"
WORK="$(mktemp -d)"; PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT
pass=0; fail=0
check() { # name, expected http, jq-free python condition on body, request body file, port
  local name="$1" want="$2" cond="$3" body="$4" port="$5" code
  code=$(curl -s -m 180 -o "$WORK/out.json" -w '%{http_code}' -H 'content-type: application/json' \
    --data-binary @"$body" "http://127.0.0.1:$port/v1/nexus/vision/mirage" || echo 000)
  if [ "$code" = "$want" ] && python3 -I -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if ($cond) else 1)" "$WORK/out.json"; then
    echo "PASS $name (HTTP $code)"; pass=$((pass+1))
  else
    echo "FAIL $name (HTTP $code): $(head -c 300 "$WORK/out.json")"; fail=$((fail+1))
  fi
}
start() { # port, extra env
  env $2 "$BIN" serve --models-dir "$MODELS_DIR" --host 127.0.0.1 --port "$1" > "$WORK/server-$1.log" 2>&1 & PIDS+=($!)
  for _ in $(seq 1 60); do curl -s -m 2 "http://127.0.0.1:$1/health" >/dev/null 2>&1 && return 0; sleep 1; done
}
B64="$(base64 -w0 "$PICTURE")"
mk() { printf '%s' "$2" > "$WORK/$1.json"; }
mk masks "{\"image\":\"data:image/png;base64,$B64\",\"masks\":\"polygons\"}"
mk bitmap "{\"image\":\"$B64\",\"masks\":\"bitmap\",\"read_text\":false}"
mk both "{\"image\":\"$B64\",\"engine\":\"both\"}"
mk badname "{\"image\":\"$B64\",\"model\":\"../etc\"}"
mk badconf "{\"image\":\"$B64\",\"conf\":2}"
mk unknown "{\"image\":\"$B64\",\"cmd\":\"x\"}"
mk notimage '{"image":"aGVsbG8="}'
mk badmask "{\"image\":\"$B64\",\"masks\":\"merged\"}"
start 11601 ""
check native-with-masks 200 "len(d['native']['objects'])>=4 and all(o.get('mask') for o in d['native']['objects']) and any(t['string'] for t in d['native']['text'])" "$WORK/masks.json" 11601
check native-bitmap 200 "all(sum(o['mask']['counts'])==o['mask']['size'][0]*o['mask']['size'][1] for o in d['native']['objects'])" "$WORK/bitmap.json" 11601
check official-off-by-default 403 "d['refused']=='mirage-official-off'" "$WORK/both.json" 11601
check bad-model-name 422 "d['refused']=='mirage-model-name-invalid'" "$WORK/badname.json" 11601
check bad-threshold 400 "d['refused']=='threshold-invalid'" "$WORK/badconf.json" 11601
check bad-mask-format 400 "d['refused']=='masks-invalid'" "$WORK/badmask.json" 11601
check not-an-image 422 "d['refused']=='image-invalid'" "$WORK/notimage.json" 11601
# Unknown fields are refused by the JSON extractor (axum answers 422 with a plain-text body).
code=$(curl -s -m 30 -o /dev/null -w '%{http_code}' -H 'content-type: application/json' --data-binary @"$WORK/unknown.json" http://127.0.0.1:11601/v1/nexus/vision/mirage || true)
if [ "$code" = 422 ] || [ "$code" = 400 ]; then echo "PASS unknown-field-refused (HTTP $code)"; pass=$((pass+1)); else echo "FAIL unknown-field-refused (HTTP $code)"; fail=$((fail+1)); fi
start 11602 "NEXUS_MIRAGE_OFFICIAL=1"
check opt-in-both-keeps-native 200 "len(d['native']['objects'])>=4 and 'official' in d" "$WORK/both.json" 11602
echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]
