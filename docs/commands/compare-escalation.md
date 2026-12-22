# `compare_escalation.py`: is a second model worth asking? (NBS-48, NXDB-74)

`scripts/decision/compare_escalation.py` answers one question before you use
[`nexus-runtime decide --escalate-below`](decide.md): on questions whose answers you know, how good are the small model
alone, the large model alone, and the small one asking the large one when it is unsure? It works from the plain answers
of both models, so one measurement gives every threshold.

```text
python3 -I scripts/decision/compare_escalation.py FIRST.jsonl SECOND.jsonl --decisions FILE [--thresholds LIST] [--rows NEW.csv]
```

Privileges: an ordinary user. No network. Dependencies: the Python 3 standard library.

| Argument | Type | Default | Meaning |
|---|---|---|---|
| `FIRST.jsonl` | file | required | plain `decide --items` output of the first (small) model; every item needs its known answer |
| `SECOND.jsonl` | file | required | the same for the second (larger) model, on the same items |
| `--decisions FILE` | file | required | output of `nxdb escalate decide FIRST.jsonl` (nexus-database): the confidence of every answer, read through the model's temperature. Its `--threshold` does not matter here |
| `--thresholds LIST` | numbers | `0.6,0.7,0.8,0.9` | up to 20 thresholds from 0 to 1, comma-separated. An answer below the threshold is unsure |
| `--rows NEW.csv` | file | none | also writes `id,kind,first_right,second_right,first_confidence` per item: enough to check every number, without question or option text. The file must not exist |
| `-h`, `--help` | flag | off | prints the help |

Environment variables: none. Exit code 0: the tables are printed. Exit code 2: a wrong option, or an input that can't be
used (one line on standard error, no table).

## Steps

```bash
# 1. temperatures, from practice questions that are not used afterwards
for m in small large; do
  nexus-runtime decide models/$m.gguf --items practice.jsonl > $m.practice.jsonl
  nxdb escalate fit $m.practice.jsonl --model $m --temps temps.json
  nexus-runtime decide models/$m.gguf --items test.jsonl > $m.test.jsonl
done
# 2. the small model's confidences, and the comparison
nxdb escalate decide small.test.jsonl --model small --temps temps.json --threshold 0.8 > small.decisions.json
python3 -I scripts/decision/compare_escalation.py small.test.jsonl large.test.jsonl --decisions small.decisions.json
```

Choose the threshold on the practice questions, then look at the test questions once. A threshold chosen on the test
questions looks better than it is.

## Reading the table

One table for all items, then one per kind of question (`choice`, `score`, `yes_no`) when there is more than one kind.

| Column | Meaning |
|---|---|
| Asked twice | questions the first model was unsure about |
| Right with both | right answers when those questions get the second model's answer |
| Fixed / broken | wrong answers that became right, and right ones that became wrong |
| Same number picked at random | right answers to expect when as many questions, picked at random, went to the second model. If "right with both" is not clearly higher, the first model's confidence is of no use here |
| Chance of that at random | how often random picks do at least as well (exact, from all possible picks) |
| p against first alone, p against second alone | exact two-sided sign test on the questions where the two results differ. A small p means the difference is not chance; it does not say which side is better, the counts do |

Asking a second model is a trade, not a free gain: it can cost less than sending every question to the large model, and
it is rarely better than that. How much time it saves depends on how much slower the large model is on your computer.

## Security

Input files are untrusted: JSON only (CWE-502), at most 64 MiB a file and 100,000 items (CWE-400), checked types, ids
from an allow-list so that none can start a terminal escape or a spreadsheet formula (CWE-117, CWE-1236). Files that
are not about the same items, that disagree, or that come from an escalating run (which already mixes two models)
stop the script (CWE-636). An existing CSV is never overwritten (CWE-367).

Tests: `tests/test_compare_escalation.py` (the chances are checked against trying every possibility), run
[`2026-12-22_164103Z_bench_1a699c7`](../../HistoryTest/runs/2026-12-22_164103Z_bench_1a699c7/RUN.md). Measured:
[`2026-12-22_163135Z_bench_1a699c7`](../../HistoryTest/runs/2026-12-22_163135Z_bench_1a699c7/RUN.md) (two
Qwen2.5 models on 300 questions; what it says is in [decision-primitives.md](../features/decision-primitives.md),
section 8).
