#!/usr/bin/env bash
# Runs one real Hermes Agent task through a router; records output, files, tap log and timings.
# Usage: KEY=<api key> hermes_run.sh <name> <base_url> <model>
set -euo pipefail
name="$1"; prov="$2"; model="$3"
out="/tmp/runs/$name"; rm -rf "$out"; mkdir -p "$out/work"
for m in qwen3:0.6b qwen3:1.7b qwen2.5:0.5b; do curl -s --noproxy '*' localhost:11434/api/generate -d "{\"model\":\"$m\",\"keep_alive\":0}" >/dev/null; done
# Hermes "custom" provider: OpenAI-compatible base URL + model (its documented non-interactive setup).
printf 'model:\n  provider: custom\n  base_url: %s\n  default: %s\n  api_key: %s\n' "$prov" "$model" "${KEY:-nexus-local}" > /tmp/hhome/.hermes/config.yaml
sleep 2; : > /tmp/tap.jsonl; cd "$out/work"; start=$(date +%s)
set +e
env -i PATH="$PATH" HOME=/tmp/hhome NO_PROXY=localhost,127.0.0.1 no_proxy=localhost,127.0.0.1 OPENAI_API_KEY="[REDACTED:secret]" \
  timeout 1500 /tmp/hermes-venv/bin/hermes chat -Q --yolo  --max-turns 6 \
  -q "Create a file named hello.txt in the current directory whose content is exactly the word hi. Use your file writing tool." > "$out/hermes.out" 2> "$out/hermes.err"
rc=$?; set -e; end=$(date +%s)
cp /tmp/tap.jsonl "$out/tap.jsonl"
{ echo "exit=$rc"; echo "seconds=$((end-start))"; if [ -f hello.txt ]; then echo "hello.txt=present content=$(head -c 50 hello.txt)"; else echo "hello.txt=missing"; fi; } > "$out/summary.txt"
cat "$out/summary.txt"; tail -c 600 "$out/hermes.out"; tail -c 400 "$out/hermes.err"
