#!/usr/bin/env bash
# Scratch: score the ACC-5 Focus run against the plain T=0.8 samples and best-of-4.
set -euo pipefail
cd /home/user/acc
L=/home/user/nexus-engine/scripts/lcb/nexus_lcb.py
M=/home/user/nexus-engine/scripts/lcb/accuracy_modes.py
P=/home/user/lcbdata/set80.jsonl
python3 -I $L eval --problems $P --samples focus/f15.jsonl --out focus/f15-eval.jsonl
python3 -I $L compare --a out/samp-eval.jsonl --b focus/f15-eval.jsonl > focus/compare-samp-vs-f15.json
python3 -I $M bestof --problems $P --samples out/g15.jsonl focus/f15.jsonl --n 4 --out focus/bf15.jsonl --stats focus/bf15-stats.json
python3 -I $L eval --problems $P --samples focus/bf15.jsonl --out focus/bf15-eval.jsonl
python3 -I $L compare --a archive/res/b15-eval.jsonl --b focus/bf15-eval.jsonl > focus/compare-b15-vs-bf15.json
python3 -I $L compare --a out/g15-eval.jsonl --b focus/bf15-eval.jsonl > focus/compare-g15-vs-bf15.json
