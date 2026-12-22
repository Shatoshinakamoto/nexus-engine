# 2026-12-22_095101Z_distil_6387e08 — Autonomous distillation on two real models: Qwen2.5 1.5B teaches Qwen2.5 0.5B maths

- **Date (UTC) / duration:** 2026-12-22T09:51:01Z / 1207.0 s
- **Requested by / task or thread:** DST-1..7
- **Commit / branch / PR:** 6387e081398d680af7f312c4173401854e857686 (plus uncommitted changes) / claude/project-thread-tt1cxu
- **Area / components under test:** distil (e2e test)
- **Machine:** cloud container

## What was tested and why

The whole chain with real models and real signed benchmark results: nexus-runtime distil-auto must pick the teacher from the scores alone, train the student, decide on held-out rows, and sign plan and result. Then the records are audited, copied to a second ledger and attacked.

## How it was run

Signed GSM8K results on the same 100 questions: Qwen2.5-0.5B-Instruct Q4_K_M 51 right (record of run 2026-12-21_113259Z_bench_f6e33f8), Qwen2.5-1.5B-Instruct Q4_K_M 72 right (measured for this run, another producer key). Training rows: 600 GSM8K train questions with their reference solutions, 60 others held out, none of them among the benchmark questions. 60 steps, rank 8, learning rate 0.0002, logits mode; 20 held-out answers checked before and after. CPU only, 4 cloud cores. Models: Apache-2.0, from the publisher's Hugging Face repositories.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1207.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6387e081398d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_095101Z_distil_6387e08`
