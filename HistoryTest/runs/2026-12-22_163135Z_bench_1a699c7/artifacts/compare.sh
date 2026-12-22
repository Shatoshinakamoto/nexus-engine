set -eu
cd /home/user/nexus-engine
S=/tmp/nbs48b/real/qwen2.5-0.5b-instruct-q4_k_m L=/tmp/nbs48b/real/qwen2.5-1.5b-instruct-q4_k_m
T=0.5,0.6,0.7,0.8,0.9
echo "=== the 300 test questions"
python3 -I scripts/decision/compare_escalation.py $S.test.jsonl $L.test.jsonl --decisions $S.test.decisions.json --thresholds $T --rows /tmp/nbs48b/out/test-rows.csv
echo "=== the 150 practice questions (the temperatures were fitted on them)"
python3 -I scripts/decision/compare_escalation.py $S.fit.jsonl $L.fit.jsonl --decisions $S.fit.decisions.json --thresholds $T --rows /tmp/nbs48b/out/practice-rows.csv
