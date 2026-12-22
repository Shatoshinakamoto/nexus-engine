# 2026-12-22_103103Z_bench_c570d5e — NBS-47 local model pick: real binary gate

- **Date (UTC) / duration:** 2026-12-22T10:31:03Z / 25.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c570d5ee4f0c71e42b6472fbd0e3e7bb569b5262 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/real/nbs_local_pick_check.sh: the built nexus-bench picks the smallest of three weight files that meets a minimum GSM8K score from results signed by this computer's key; other keys, old runs, newer bad runs, renamed files, links and bad arguments are refused. Also the real Qwen2.5-0.5B Q4_K_M file with its real signed GSM8K run (51 of 100): picked at 0.51, refused at 0.52.

## How it was run

Built debug binaries; NBS_REAL_DIR points at the scratch folder with the real model file and its signed records. No network, no GPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 25.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c570d5ee4f0c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_103103Z_bench_c570d5e`
