#!/usr/bin/env bash
# NTI-100 gate: Claude Code, Codex and Qwen Code chat cells straight to nexus-runtime (no proxy, no router).
# Dummy local keys only; telemetry off; stdin closed (Codex otherwise waits for more input).
set -euo pipefail
OUT=/tmp/nti100/gate
BASE=http://127.0.0.1:11500
M=qwen2.5-coder-1.5b-instruct-q4_k_m
P="Reply with the single word: ready"
cell() { local name=$1; shift; local s; s=$(date +%s); set +e; "$@" < /dev/null > "$OUT/$name.out" 2> "$OUT/$name.err"; local rc=$?; set -e
  echo "{\"cell\":\"$name\",\"exit\":$rc,\"seconds\":$(( $(date +%s)-s )),\"ready\":$(grep -qi '^ready' "$OUT/$name.out" && echo true || echo false)}" | tee -a "$OUT/cells.jsonl"; }
H=$(mktemp -d)
cell claude-code env -i PATH=/opt/node22/bin:/usr/bin:/bin HOME="$H" ANTHROPIC_BASE_URL=$BASE ANTHROPIC_AUTH_TOKEN=[REDACTED:secret] \
  ANTHROPIC_MODEL=$M ANTHROPIC_SMALL_FAST_MODEL=$M DISABLE_TELEMETRY=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 \
  API_TIMEOUT_MS=560000 timeout 580 claude -p "$P" --system-prompt "You are a terse assistant." --tools "Write"
CH=/tmp/nti100/codex-home
cell codex bash -c "cd /tmp/nti100/codex-work && env -i PATH=/usr/bin:/bin HOME=$CH CODEX_HOME=$CH/.codex NEXUS_KEY=[REDACTED:secret] timeout 580 /tmp/clients/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex exec --skip-git-repo-check --sandbox read-only '$P'"
Q=$(mktemp -d)
cell qwen-code bash -c "cd $Q && env -i PATH=/opt/node22/bin:/usr/bin:/bin HOME=$Q OPENAI_BASE_URL=$BASE/v1 OPENAI_API_KEY=[REDACTED:secret] OPENAI_MODEL=$M QWEN_TELEMETRY_ENABLED=false QWEN_CODE_SUPPRESS_YOLO_WARNING=1 timeout 580 /tmp/clients/node_modules/.bin/qwen -p '$P' --yolo --auth-type openai --system-prompt 'You are a terse assistant.'"
