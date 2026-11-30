#!/usr/bin/env bash
# After the orphaned 671B fuse (PID given as $1) exits: sliced reload of the fused
# model and a short llama.cpp generation from it. Logs to runs/fuse-671b/.
set -uo pipefail
cd A:/nexus-600b
while tasklist //FI "PID eq $1" | grep -q nexus-ollama; do sleep 60; done
B=bin/nexus-ollama-v7.exe
F=runs/fuse-671b
ls -la "$F/out" > "$F/01-outputs.txt"
( time "$B" slice-run --model "$F/out/fused-00001-of-00009.gguf" --budget auto --auto-fraction 0.5 --workers 8 --sweeps 1 --out "$F/02-slice.json" ) > "$F/02-slice.log" 2>&1
echo "reslice exit=$?"
LS="C:/Users/[REDACTED:username]/.lmstudio/extensions/backends/llama.cpp-win-x86_64-vulkan-avx2-2.83.0/llama-server.exe"
"$LS" -m "$F/out/fused-00001-of-00009.gguf" --host 127.0.0.1 --port 18732 -ngl 0 --device none -c 512 -t 12 > "$F/03-server.log" 2>&1 &
for i in $(seq 1 1800); do curl -s -m 2 http://127.0.0.1:18732/health | grep -q ok && break; sleep 2; done
curl -s -m 7200 http://127.0.0.1:18732/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"What is 17 * 23? Reply with just the number."}],"temperature":0,"max_tokens":24,"seed":1}' > "$F/03-chat.json"
echo "chat exit=$?"
taskkill //F //IM llama-server.exe >/dev/null 2>&1
echo done
