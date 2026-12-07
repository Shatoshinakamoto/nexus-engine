#!/usr/bin/env bash
# Runs one prompt file through the native NEXUS runtime (no Ollama/llama.cpp) and prints the JSON result.
# Usage: run_model.sh MODEL.gguf PROMPT_FILE MAX_TOKENS
set -euo pipefail
model="$1"; prompt_file="$2"; max="$3"
exec /home/user/nexus-engine/target/release/nexus-runtime run "$model" --chat --prompt "$(cat "$prompt_file")" \
  --max-tokens "$max" --temp 0 --seed 7 --json
