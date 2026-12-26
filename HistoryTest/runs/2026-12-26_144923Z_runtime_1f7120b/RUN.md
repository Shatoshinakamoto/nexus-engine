# 2026-12-26_144923Z_runtime_1f7120b — nexus-runtime: the 7 test programs that had met the free-space guard, run again with free space

- **Date (UTC) / duration:** 2026-12-26T14:49:23Z / 226.6 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 1f7120b4e26e75af387f203bb6f66075a4ef447a / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

The programs with failures in 2026-12-26_142417Z_runtime_e692ed2 that were caused by a nearly full disk.

## How it was run

cargo test, debug profile, about 30 GiB free

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 102, failed 0, skipped 3 (tests); exit code 0; duration 226.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1f7120b4e26e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_144923Z_runtime_1f7120b`
