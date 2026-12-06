#!/usr/bin/env bash
# Runs one real Claude Code prompt through a router; records output, files, tap log and timings.
# Usage: cc_run.sh <name> <base_url> <token> <model> [tools]
set -euo pipefail
name="$1"; base="$2"; tok="$3"; model="$4"; tools="${5:-Write}"
out="/tmp/runs/$name"; rm -rf "$out"; mkdir -p "$out/work"
# Cold start: unload every model so both routers start equal.
for m in qwen3:0.6b qwen3:1.7b qwen2.5:0.5b; do curl -s --noproxy '*' localhost:11434/api/generate -d "{\"model\":\"$m\",\"keep_alive\":0}" >/dev/null || true; done
sleep 2
: > /tmp/tap.jsonl
cd "$out/work"
start=$(date +%s)
set +e
env -i PATH="$PATH" HOME=/tmp/cchome NO_PROXY=localhost,127.0.0.1 ANTHROPIC_BASE_URL="$base" ANTHROPIC_AUTH_TOKEN="$tok" \
  ANTHROPIC_MODEL="$model" ANTHROPIC_SMALL_FAST_MODEL="$model" ANTHROPIC_DEFAULT_HAIKU_MODEL="$model" \
  DISABLE_TELEMETRY=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
  timeout 1500 claude -p "Create a file named hello.txt whose content is exactly the word hi. Use the Write tool." \
  --tools "$tools" --permission-mode acceptEdits --output-format json > "$out/claude.json" 2> "$out/claude.err"
rc=$?
set -e
end=$(date +%s)
cp /tmp/tap.jsonl "$out/tap.jsonl"
{ echo "exit=$rc"; echo "seconds=$((end-start))"; if [ -f hello.txt ]; then echo "hello.txt=present content=$(cat hello.txt | head -c 50)"; else echo "hello.txt=missing"; fi; } > "$out/summary.txt"
cat "$out/summary.txt"
python3 -c "import json;d=json.load(open('$out/claude.json'));print('is_error',d.get('is_error'),'turns',d.get('num_turns'),'result',repr(d.get('result'))[:200])" 2>/dev/null || tail -c 400 "$out/claude.json"
