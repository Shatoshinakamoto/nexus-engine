# 2026-12-21_003903Z_runtime-nxdb41-sd-real_0b721be — PC-NXDB-41-1 cloud: SD 2.1-base pixel identity, safetensors vs NXDB partitions

- **Date (UTC) / duration:** 2026-12-21T00:39:03Z / 667.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0b721be38a03d7d396f8bd9db6634a95a1a33eb1 / not recorded
- **Area / components under test:** runtime-nxdb41-sd-real (integration test)
- **Machine:** cloud container

## What was tested and why

Loads SD 2.1-base from the original safetensors folder and from NXDB .nxdbp partitions and checks both images (512x512 DDIM 20 steps, 256x256 UniPC 12 steps) are byte-identical

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 667.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0b721be38a03` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_003903Z_runtime-nxdb41-sd-real_0b721be`
