# 2026-12-22_073432Z_runtime-nxdb47-lineage-real_7aa884a — NXDB-47 store-built grown/merged models: real logits

- **Date (UTC) / duration:** 2026-12-22T07:34:32Z / 26.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7aa884add0dabec063f2ed764d66b73698eb4927 / not recorded
- **Area / components under test:** runtime-nxdb47-lineage-real (integration test)
- **Machine:** cloud container

## What was tested and why

PC-NXDB-47-1 store depth grow vs engine run_grow (Qwen2.5-0.5B Q8_0), PC-NXDB-47-2 store linear merge vs reference blend (SmolLM2-135M F16)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 26.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7aa884add0da` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_073432Z_runtime-nxdb47-lineage-real_7aa884a`
