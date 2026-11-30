#!/usr/bin/env bash
# 671B part 2 (owner PC): (1) dynamic slicing under a real 48 GiB memory hog with a
# 10-minute pressure wait, first 60 slices; (2) linear fuse of DeepSeek-V3-0324 and
# DeepSeek-R1-0528 (MLA layout adapter), sliced reload, llama.cpp answer.
set -uo pipefail
cd A:/nexus-600b
B=bin/nexus-ollama-v5.exe
SRC='A:\nexus-600b\sources\deepseek-v3-0324-q4km\Q4_K_M'
O=runs/671b
( sleep 30; python -I -c "
import time
blocks = []
for _ in range(48):
    b = bytearray(1 << 30)
    for i in range(0, len(b), 4096): b[i] = 1
    blocks.append(b); time.sleep(0.5)
print('hog holding 48 GiB', flush=True)
time.sleep(180)
print('hog released', flush=True)
" ) > "$O/06-hog.log" 2>&1 &
HOG=$!
( time "$B" slice-run --model "$O/deepseek-v3-0324.nxm" --store "$O/store" --root "dsv3=$SRC" --budget auto --auto-fraction 0.6 --min-free-mib 8192 --pressure-wait-s 600 --workers 8 --sweeps 1 --limit-slices 60 --out "$O/06-slice-pressure.json" ) > "$O/06-slice-pressure.log" 2>&1
echo "06 exit=$?"
wait "$HOG"
F=runs/fuse-671b
rm -rf "$F/out"
mkdir -p "$F"
A1=sources/deepseek-v3-0324-q4km/Q4_K_M/DeepSeek-V3-0324-Q4_K_M-00001-of-00009.gguf
R1=sources/deepseek-r1-0528-q4km/Q4_K_M/DeepSeek-R1-0528-Q4_K_M-00001-of-00009.gguf
( time "$B" slice-fuse --a "$A1" --b "$R1" --out-dir "$F/out" --method linear --t 0.5 --out-type q4_0 --workers 12 --report "$F/report.json" ) > "$F/01-fuse.log" 2>&1
echo "fuse exit=$?"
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
