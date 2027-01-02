#!/usr/bin/env bash
# LTX-E31 step 1 evidence: one session, one machine, nothing else running. Parts: ref paint compare convert chat live
set -uo pipefail
cd /home/user/nexus-engine
O=/tmp/ltx-build/sana-ev; mkdir -p "$O"
M=/home/user/ltxmodels; S=$M/sana-sprint-0.6b; PY="/tmp/ltx-build/sana/venv/bin/python -I"
P=target/release/examples/sana_sprint_probe; OLD=/tmp/ltx-build/old
for part in "$@"; do case $part in
 ref) for size in 1024 512; do rm -f "$O/ref$size.safetensors"; $PY scripts/research/ltx_e31_sana_reference.py "$S" "$O/ref$size.safetensors" --size $size --rounds 3 >> "$O/reference.jsonl" 2>"$O/reference.err"; done;;
 refbf) rm -f "$O/refbf.safetensors"; $PY scripts/research/ltx_e31_sana_reference.py "$S" "$O/refbf.safetensors" --size 1024 --text-numbers bf16 >> "$O/reference.jsonl" 2>>"$O/reference.err";;
 paint) for size in 1024 512; do rm -f "$O/p$size.png"; $P paint "$S" $size $size 2 7 0 3 "$O/p$size.png" >> "$O/paint.jsonl"; done;;
 compare) for r in ref1024 ref512 refbf; do echo "{\"reference\":\"$r\"}" >> "$O/compare.jsonl"; $P compare "$S" "$O/$r.safetensors" >> "$O/compare.jsonl"; done;;
 convert) # nexus-ollama of main before this change against this branch: same bytes, less time
   for policy in q8_0 q4_0; do for r in 1 2 3; do for w in before after; do
     bin=$OLD/nexus-ollama-main; [ $w = after ] && bin=target/release/nexus-ollama
     rm -f "$O/c-$w.nexus"; s=$(date +%s.%N); "$bin" compile "$M/qwen2.5-0.5b-instruct" -o "$O/c-$w.nexus" --policy $policy > "$O/c-$w.log" 2>&1; rc=$?; e=$(date +%s.%N)
     echo "{\"policy\":\"$policy\",\"round\":$r,\"program\":\"$w\",\"exit\":$rc,\"seconds\":$(python3 -I -c "print(round($e-$s,2))"),\"sha256\":\"$(sha256sum "$O/c-$w.nexus" | cut -c1-64)\"}" >> "$O/convert.jsonl"
   done; done; done; rm -f "$O"/c-*.nexus;;
 chat) for w in before after; do
     bin=$OLD/nexus-runtime-before-wordlist; [ $w = after ] && bin=target/release/nexus-runtime
     "$bin" run "$M/_chat/gemma-2-2b-it-hf" --chat --json --include-prompt-token-ids --max-tokens 40 --prompt "What is the capital of France? Answer in one sentence." > "$O/chat-$w.json" 2> "$O/chat-$w.err"; echo "exit $?" >> "$O/chat-$w.err"; done;;
 esac; done
