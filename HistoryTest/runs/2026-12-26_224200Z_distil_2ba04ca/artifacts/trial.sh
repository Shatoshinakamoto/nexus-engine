# trial.sh TAG FILE  -- lesson on the texts of FILE (generated beforehand) with the teacher's word probabilities
set -eu; T=/tmp/dp/tt/trial-$1; mkdir -p $T/home
python3 -I - "$1" "$2" "$T" <<'P'
import json,sys
tag,f,t=sys.argv[1:]
rows=[json.loads(l) for l in open('/tmp/dst/rows_pc/train.jsonl')]
got=sorted((json.loads(l) for l in open(f)),key=lambda r:r['i'])
got=[g for g in got if (g['right'] if tag=='teacher' else g['stop'])][:150]
open(t+'/train.jsonl','w').writelines(json.dumps({'prompt':rows[g['i']]['prompt'],'answer':g['text']})+'\n' for g in got)
held=[json.loads(l) for l in open('/tmp/dst/rows_pc/heldout.jsonl')][:110]
own={r['i']:r['text'] for r in map(json.loads,open('/tmp/dp/tt/held.out')) if r['right'] and any(c.isdigit() for c in r['text'].strip().splitlines()[-1])}
# the loss is measured on the teacher's right texts where there are any; right() reads the same final number
open(t+'/heldout.jsonl','w').writelines(json.dumps({'prompt':r['prompt'],'answer':own.get(i,r['answer'])})+'\n' for i,r in enumerate(held))
print('held-out with teacher text',sum(i in own for i in range(110)))
print(tag,len(got),'rows, right',sum(g['right'] for g in got))
P
S=/tmp/dst/models/qwen2.5-0.5b-instruct-gguf/qwen2.5-0.5b-instruct-q4_k_m.gguf
E=$(ls /tmp/dst/models/qwen2.5-1.5b-instruct-gguf/*q4_k_m.gguf)
HOME=$T/home /tmp/dp/bin3/nexus-runtime distil --student $S --teacher $E --train $T/train.jsonl --heldout $T/heldout.jsonl \
 --benchmark /tmp/dst/bench/items/gsm8k/items.jsonl --text reference --steps 300 --lr 0.00005 --check-answers 100 --out $T/adapter.nxu --report $T/run.json \
 --key $T/key --checkpoint $T/ck > $T/out 2>&1; echo "exit $?" >> $T/out
