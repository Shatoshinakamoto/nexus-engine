#!/usr/bin/env bash
# NFL-1 real run: models loaded directly by nexus-runtime (no .nxm conversion, no Ollama/llama.cpp process).
set -euo pipefail
BIN=./target/release/nexus-runtime
M=${NFL_MODELS:?set NFL_MODELS}
export OLLAMA_MODELS="$M/ollama" LMSTUDIO_MODELS="$M/none"
ask() { # model prompt
  local s e; s=$(date +%s%N)
  "$BIN" run "$1" --chat --prompt "$2" --max-tokens 48 2>&1 | grep -v '^\s*$'
  e=$(date +%s%N); echo "wall_ms=$(( (e - s) / 1000000 ))"; echo "---"
}
QS=("What is the capital of France? Answer in one word."
    "What is 12 times 12? Answer with the number only."
    "Name the largest planet in the Solar System in one word.")
for model in ollama:qwen2.5:0.5b ollama:qwen2.5:0.5b-instruct-q8_0 "$M/hf/SmolLM2-135M-Instruct"; do
  echo "=== $model"
  for q in "${QS[@]}"; do echo "Q: $q"; ask "$model" "$q"; done
done
# A plain GGUF file path (LM Studio / downloaded file layout): the Q8_0 blob under a .gguf name.
mkdir -p "$M/files"
[ -f "$M/files/qwen2.5-0.5b-instruct-q8_0.gguf" ] && [ ! -L "$M/files/qwen2.5-0.5b-instruct-q8_0.gguf" ] || { rm -f "$M/files/qwen2.5-0.5b-instruct-q8_0.gguf"; cp "$M/ollama/blobs/sha256-4829649671bf775152642cfbbe771ef8b87a68a94e31a8e8995e1c6e5167edb2" "$M/files/qwen2.5-0.5b-instruct-q8_0.gguf"; }
echo "=== plain gguf file (no Ollama template: raw completion)"
s=$(date +%s%N); "$BIN" run "$M/files/qwen2.5-0.5b-instruct-q8_0.gguf" --prompt "The capital of France is" --max-tokens 8 2>&1; e=$(date +%s%N); echo "wall_ms=$(( (e - s) / 1000000 ))"
# Reference: the same Q8_0 model converted to .nexus (q8_0 policy) must give the same greedy answer.
REF=$(mktemp -d)
trap 'rm -rf "$REF"' EXIT
./target/release/nexus-ollama compile "$M/files/qwen2.5-0.5b-instruct-q8_0.gguf" -o "$REF/q.nexus" --policy q8_0 >/dev/null 2>&1
echo "=== converted .nexus reference (q8_0)"
"$BIN" run "$REF/q.nexus" --prompt "The capital of France is" --max-tokens 8 2>&1
