# 2026-12-22_061523Z_bench_d0f4410 — NBS-13 judge runner real gate: Qwen2.5-0.5B judge on a GSM8K calibration set

- **Date (UTC) / duration:** 2026-12-22T06:15:23Z / 93.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d0f44105f1d467ab0226e48d6b777bd31bff62ab (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

nexus-bench judge prompt/commit/reveal/verify/calibrate with a real open-weight judge served by nexus-runtime; refusals on real records

## How it was run

bash scripts/real/nbs_judge_real.sh (40 pinned GSM8K items, gold known by construction)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 93.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d0f44105f1d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_061523Z_bench_d0f4410`
