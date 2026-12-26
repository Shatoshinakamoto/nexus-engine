# 2026-12-26_145318Z_runtime_6bc547f — nexus-runtime: the real-model test program (CAP-340, 358, 376, 382, SWP-R10) as CI runs it

- **Date (UTC) / duration:** 2026-12-26T14:53:18Z / 1014.4 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 6bc547fb333688fb00be297748a2c6d8286e9522 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

The 5 tests that failed in 2026-12-26_142417Z_runtime_e692ed2 because the models were not there.

## How it was run

cargo test --release with the pinned models of scripts/real/models.lock.json

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 1014.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6bc547fb3336` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_145318Z_runtime_6bc547f`
