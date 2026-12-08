# 2026-12-08_200003Z_claude-ui_38f5c1a — claude-ui full suite after Phase D isolation readout

- **Date (UTC) / duration:** 2026-12-08T20:00:03Z / 15.6 s
- **Requested by / task or thread:** p2p-porting-desktop-redesign
- **Commit / branch / PR:** 38f5c1a385f37d37c605b91a2ef6f6154ccc1f98 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

all claude-ui node:test files, including gateway-admin (10) and share-compute

## How it was run

npm test in claude-ui (tsx + node:test)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 426, failed 0, skipped 3 (tests); exit code 0; duration 15.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `38f5c1a385f3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_200003Z_claude-ui_38f5c1a`
