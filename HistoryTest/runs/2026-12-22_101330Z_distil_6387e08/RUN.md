# 2026-12-22_101330Z_distil_6387e08 — Evidence files of the real distillation run: signed scores, teacher benchmark, ledger records

- **Date (UTC) / duration:** 2026-12-22T10:13:30Z / not recorded
- **Requested by / task or thread:** DST-1..7
- **Commit / branch / PR:** 6387e081398d680af7f312c4173401854e857686 (plus uncommitted changes) / claude/project-thread-tt1cxu
- **Area / components under test:** distil (bench test)
- **Machine:** cloud container

## What was tested and why

The inputs and outputs of run 2026-12-22_095101Z_distil_6387e08, so that anyone can check the choice again: the two signed GSM8K results the step read, the answers of the teacher's benchmark, and the signed plan and result the step wrote.

## How it was run

Teacher benchmark: scripts/bench/nbs_adapters.py (gsm8k, pack data sha256 65ec5cf4..., 100 items, seed 1, greedy, 512 new tokens at most) against nexus-runtime serve with Qwen2.5-1.5B-Instruct Q4_K_M (file sha256 6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e, Apache-2.0, repository commit 91cad51170dc346986eccefdc2dd33a9da36ead9), four requests at a time through the batching scheduler, then nexus-bench sign-result --pq with a throwaway producer key. The 0.5B result is the record of run 2026-12-21_113259Z_bench_f6e33f8, unchanged. Speed figures in the new result are too low: other programs used the same 4 cores. They are never part of a score.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Qwen2.5-1.5B-Instruct Q4_K_M: 72 of 100 right (Wilson 95 % 62.5 to 79.9). Qwen2.5-0.5B-Instruct Q4_K_M: 51 of 100. Question by question the 1.5B wins 29 and loses 8, so it is proven better at maths (lower bound 0.63, rule needs above 0.5 and at least 6 decided). Ledger: plan bafkreia6r6...eysa and result bafkreiftrm...2r4m, kept false, reason answers_got_worse. Folder not-a-record: the first 57 answers of Qwen2.5-Coder-1.5B Q8_0 on the same questions (24 right, against 30 of the 0.5B on those 57). That run was stopped, is not signed and decides nothing; it is kept only because it shows that the larger model was not the better one.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

The files are the ones the gate run read and wrote; both score records and both ledger records verify.

## How to reproduce

nexus-bench verify on the files in results/scores; nexus-distil import results/ledger/*.json --ledger NEW; nexus-distil audit results/scores --plan bafkreia6r6ezu2vrnt2rgz4dzzogqn6tg76jvm7dnahvsg44hu34p7eysa --ledger NEW.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/not-a-record/qwen2.5-coder-1.5b-q8_0-first-57-answers.jsonl`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/ledger/bafkreia6r6ezu2vrnt2rgz4dzzogqn6tg76jvm7dnahvsg44hu34p7eysa.json`: result file
- `results/ledger/bafkreiftrmt5tp4bjd2tkth5a3rybnjof776bh7ngv6wg7xmb352gw2r4m.json`: result file
- `results/ledger/step.json`: result file
- `results/scores/qwen2.5-0.5b-instruct-gsm8k.json`: result file
- `results/scores/qwen2.5-1.5b-instruct-gsm8k.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/teacher-benchmark/samples.jsonl`: result file
- `results/teacher-benchmark/summary.json`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_101330Z_distil_6387e08`
