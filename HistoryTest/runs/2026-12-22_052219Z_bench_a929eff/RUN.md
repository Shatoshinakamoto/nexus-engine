# 2026-12-22_052219Z_bench_a929eff — NBS-26 scores export gate (live Epoch AI, DeepSeek card, real Qwen run)

- **Date (UTC) / duration:** 2026-12-22T05:22:19Z / 3.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a929eff3bbf3d4fa8fb4b238a12257a495cc8a5c / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Export scores for 835 real models; equal to nexus-bench score; imports-only models have no network-only Universal; network run carries speed; no overwrite

## How it was run

bash scripts/real/nbs_export_real.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 3.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a929eff3bbf3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_052219Z_bench_a929eff`
