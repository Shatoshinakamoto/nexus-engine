#!/usr/bin/env bash
# 671B run (owner PC): wrap DeepSeek-V3-0324 Q4_K_M as a linked .nxm, verify it,
# plan slices, load it sliced (auto budget, 2 sweeps), then load it under a real
# memory hog to exercise dynamic slicing. Every step logs to runs/671b/.
set -euo pipefail
cd A:/nexus-600b
B=bin/nexus-ollama-v4.exe
SRC='A:\nexus-600b\sources\deepseek-v3-0324-q4km\Q4_K_M'
R=(--root "dsv3=$SRC")
O=runs/671b
mkdir -p "$O"
python -I - <<'PY'
import json
rels = [f"DeepSeek-V3-0324-Q4_K_M-{i:05d}-of-00009.gguf" for i in range(1, 10)]
json.dump([{"id": "deepseek-v3-0324", "name": "DeepSeek-V3-0324 Q4_K_M (unsloth GGUF)", "role": "backbone",
            "format": "gguf", "required": True, "view": None,
            "props": {"source": "huggingface.co/unsloth/DeepSeek-V3-0324-GGUF", "quant": "Q4_K_M"},
            "tag_record": None,
            "license": {"component_id": "deepseek-v3-0324", "spdx_or_family": "MIT", "flags": []},
            "source": {"linked-file-set": {"root_alias": "dsv3", "rel_paths": rels}}}],
          open("A:/nexus-600b/runs/671b/components.json", "w"), indent=1)
PY
( time "$B" composite-create -o "$O/deepseek-v3-0324.nxm" --uuid 3d5e7f90-1a2b-4c3d-9e4f-5a6b7c8d9e01 --components "$O/components.json" --store "$O/store" "${R[@]}" ) > "$O/01-create.log" 2>&1
( time "$B" composite-verify "$O/deepseek-v3-0324.nxm" --store "$O/store" "${R[@]}" ) > "$O/02-verify.log" 2>&1
( time "$B" slice-plan --model "$O/deepseek-v3-0324.nxm" --store "$O/store" "${R[@]}" --max-slice-mib 2048 --out "$O/plan.json" ) > "$O/03-plan.log" 2>&1
( time "$B" slice-run --model "$O/deepseek-v3-0324.nxm" --store "$O/store" "${R[@]}" --budget auto --auto-fraction 0.5 --workers 8 --sweeps 2 --out "$O/04-slice-auto.json" ) > "$O/04-slice-auto.log" 2>&1 || echo "04 failed" >> "$O/failures.txt"
# Memory hog: 48 GiB allocated in 1 GiB steps from 45 s into the run, held 120 s.
( sleep 45; python -I -c "
import time
blocks = []
for _ in range(48):
    b = bytearray(1 << 30)
    for i in range(0, len(b), 4096): b[i] = 1
    blocks.append(b); time.sleep(0.5)
time.sleep(120)
" ) > "$O/05-hog.log" 2>&1 &
HOG=$!
( time "$B" slice-run --model "$O/deepseek-v3-0324.nxm" --store "$O/store" "${R[@]}" --budget auto --auto-fraction 0.6 --min-free-mib 8192 --workers 8 --sweeps 1 --out "$O/05-slice-pressure.json" ) > "$O/05-slice-pressure.log" 2>&1 || echo "05 failed" >> "$O/failures.txt"
wait "$HOG" || true
echo done
