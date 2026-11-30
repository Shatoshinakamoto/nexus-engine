#!/usr/bin/env bash
# 671B fuse (owner PC): linear t=0.5 merge of DeepSeek-V3-0324 and DeepSeek-R1-0528
# (same architecture, both MIT) into Q4_0, then a sliced load of the result and a
# short llama.cpp generation from the fused model. Logs to runs/fuse-671b/.
set -euo pipefail
cd A:/nexus-600b
B=bin/nexus-ollama-v4.exe
O=runs/fuse-671b
mkdir -p "$O"
A=sources/deepseek-v3-0324-q4km/Q4_K_M/DeepSeek-V3-0324-Q4_K_M-00001-of-00009.gguf
R=sources/deepseek-r1-0528-q4km/Q4_K_M/DeepSeek-R1-0528-Q4_K_M-00001-of-00009.gguf
( time "$B" slice-fuse --a "$A" --b "$R" --out-dir "$O/out" --method linear --t 0.5 --out-type q4_0 --workers 12 --report "$O/report.json" ) > "$O/01-fuse.log" 2>&1
( time "$B" slice-run --model "$O/out/fused-00001-of-00009.gguf" --budget auto --auto-fraction 0.5 --workers 8 --sweeps 1 --out "$O/02-slice.json" ) > "$O/02-slice.log" 2>&1 || echo "02 failed" >> "$O/failures.txt"
LS="C:/Users/[REDACTED:username]/.lmstudio/extensions/backends/llama.cpp-win-x86_64-vulkan-avx2-2.83.0/llama-server.exe"
"$LS" -m "$O/out/fused-00001-of-00009.gguf" --host 127.0.0.1 --port 18732 -ngl 0 --device none -c 512 -t 12 > "$O/03-server.log" 2>&1 &
for i in $(seq 1 1800); do curl -s -m 2 http://127.0.0.1:18732/health | grep -q ok && break; sleep 2; done
curl -s -m 5400 http://127.0.0.1:18732/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"What is 17 * 23? Reply with just the number."}],"temperature":0,"max_tokens":24,"seed":1}' > "$O/03-chat.json" || true
taskkill //F //IM llama-server.exe >/dev/null 2>&1 || true
echo done
