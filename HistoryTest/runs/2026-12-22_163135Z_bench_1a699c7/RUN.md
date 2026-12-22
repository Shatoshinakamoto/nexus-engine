# 2026-12-22_163135Z_bench_1a699c7 — Escalation measured: Qwen2.5 0.5B alone, 1.5B alone, and 0.5B asking 1.5B when unsure (300 test questions)

- **Date (UTC) / duration:** 2026-12-22T16:31:35Z / 0.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1a699c7ca21aaadd560100f97b87be9ec1d565b4 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (eval test)
- **Machine:** cloud container

## What was tested and why

Is a second model worth asking (NBS-48, NXDB-74)? 200 ARC-Easy and 100 BoolQ test questions, answered by both models alone; compare_escalation.py works out what the rule of nexus-runtime decide gives for five thresholds.

## How it was run

Both models: Q4_K_M GGUF, nexus-runtime decide (optimised build of 9d09f01df), CPU only. Temperatures fitted with nxdb escalate fit on 150 other questions (100 ARC-Easy, 50 BoolQ), confidences from nxdb escalate decide. Test question file SHA-256 f334b32ef5ed6184ac9fe7ff3fd641d009614235933151b06793e7484fa5cd62, practice file c179fad811ecdd429f879bf43b01bcd49082e2807a1ffea03994f89c0d5638a5 (scripts/decision/prepare_sets.py). The threshold 0.8 was the example in the docs before these answers existed. The two CSV files hold ids, right or wrong and the confidence per question: every number can be worked out from them; no question text is stored. The answers were made while other jobs ran, so their times are not used.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Test, threshold 0.8: 0.5B alone 198 of 300 right, 1.5B alone 250, the 0.5B asking the 1.5B 246, with 196 questions (65.3 percent) asked twice. As many random picks would give 232.0 (chance of 246 or more: under 0.001). Not provably different from the 1.5B alone (p 0.289), better than the 0.5B alone (p under 0.001). The gain comes from multiple choice (170 of 200, random 156.8); on yes/no questions there is no provable gain (76 of 100, random 73.5, p 0.248 against the small model).

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

nexus-runtime decide MODEL --items FILE for both models, nxdb escalate fit and decide, then scripts/decision/compare_escalation.py (docs/commands/compare-escalation.md)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/compare.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/practice-rows.csv`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/test-rows.csv`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_163135Z_bench_1a699c7`
