#!/usr/bin/env bash
# LAN share lookup check over loopback (the cloud container has no real home network).
# Steps: make a 1-use share in a folder store, serve it with `serve --lan`, fetch it by code with
# `import --lan --lan-target`, then confirm a second fetch is refused (use count enforced).
set -euo pipefail
BIN="$1"
W="$(mktemp -d)"; trap '[ -n "${PID:-}" ] && kill "$PID" 2>/dev/null || true; rm -rf "$W"' EXIT
export HOME="$W/home"; mkdir -p "$HOME"
PASS=0; FAIL=0
ok(){ echo "PASS $1"; PASS=$((PASS+1)); }; bad(){ echo "FAIL $1"; FAIL=$((FAIL+1)); }
"$BIN" export --profile redacted -o "$W/b.nxs" >/dev/null 2>&1 || "$BIN" export -o "$W/b.nxs" >/dev/null
"$BIN" share "$W/b.nxs" --uses 1 --expires 1h --store "$W/store" > "$W/share.out" 2>&1
CODE="$(sed -n 's/.*"code": "\([0-9a-f-]*\)".*/\1/p' "$W/share.out")"
[ -n "$CODE" ] && ok "share code made (16 hex)" || bad "share code made"
PORT=47931
"$BIN" serve --lan --port "$PORT" --store "$W/store" > "$W/serve.log" 2>&1 & PID=$!
sleep 1
if "$BIN" import "$CODE" --lan --lan-target "127.0.0.1:$PORT" -o "$W/got.nxs" > "$W/imp1.log" 2>&1; then ok "first fetch over LAN protocol"; else bad "first fetch"; cat "$W/imp1.log"; fi
[ -s "$W/got.nxs" ] && ok "bundle written" || bad "bundle written"
if "$BIN" import "$CODE" --lan --lan-target "127.0.0.1:$PORT" -o "$W/got2.nxs" > "$W/imp2.log" 2>&1; then bad "second fetch refused (1 use)"; else ok "second fetch refused (1 use)"; fi
if "$BIN" import 0123456789abcdef --lan --lan-target "127.0.0.1:$PORT" -o "$W/x.nxs" >/dev/null 2>&1; then bad "unknown code refused"; else ok "unknown code refused"; fi
if grep -qiE "$CODE|${CODE//-/}" "$W/serve.log"; then bad "listener log has no code"; else ok "listener log has no code"; fi
echo "passed=$PASS failed=$FAIL"
[ "$FAIL" -eq 0 ]
