# run_trial.sh TAG -- start or go on with a trial; same settings as trial.sh, rows already written
set -u; T=/tmp/dp/tt/trial-$1
S=/tmp/dst/models/qwen2.5-0.5b-instruct-gguf/qwen2.5-0.5b-instruct-q4_k_m.gguf
E=$(ls /tmp/dst/models/qwen2.5-1.5b-instruct-gguf/*q4_k_m.gguf)
# glibc keeps freed blocks of up to 32 MB per thread; a fixed small threshold gives them back at once
export MALLOC_ARENA_MAX=2 MALLOC_MMAP_THRESHOLD_=1048576 MALLOC_TRIM_THRESHOLD_=1048576 HOME=$T/home
for n in 1 2 3 4 5 6 7 8 9 10 11 12; do
 /tmp/dp/bin3/nexus-runtime distil --student $S --teacher $E --train $T/train.jsonl --heldout $T/heldout.jsonl \
 --benchmark /tmp/dst/bench/items/gsm8k/items.jsonl --text reference --steps 300 --lr 0.00005 --check-answers 100 --out $T/adapter.nxu --report $T/run.json \
 --key $T/key --checkpoint $T/ck >> $T/out 2>&1; r=$?; echo "exit $r $(date -u +%T)" >> $T/out; [ $r = 137 ] || break; done
