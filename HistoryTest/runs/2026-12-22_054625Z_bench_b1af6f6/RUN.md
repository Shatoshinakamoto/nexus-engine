# 2026-12-22_054625Z_bench_b1af6f6 — NBS-25 HF eval-results export + preview results gate

- **Date (UTC) / duration:** 2026-12-22T05:46:25Z / 2.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b1af6f6bc47fd2345e96ad135a225071b964814b (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

nexus-bench hf-eval-results on the real archived Qwen2.5-0.5B network records, round trip through the HF importer, nexus-share preview --results against a README faking its results section

## How it was run

bash scripts/real/nbs_hf_eval_export_real.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b1af6f6bc47f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_054625Z_bench_b1af6f6`
