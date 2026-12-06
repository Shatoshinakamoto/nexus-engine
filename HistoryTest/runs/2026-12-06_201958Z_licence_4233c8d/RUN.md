# 2026-12-06_201958Z_licence_4233c8d — LIC-10b unit: shared licence-pool shape, proxy check, runtime pool check

- **Date (UTC) / duration:** 2026-12-06T20:19:58Z / 1.7 s
- **Requested by / task or thread:** licence routing thread (LIC-10b)
- **Commit / branch / PR:** 4233c8d5464ebfb6e1bcee0f4c7345981387873b / not recorded
- **Area / components under test:** licence (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-p2p-profile licence_pool tests, nexus-proxy licence_pool_is_checked_and_refused_for_ollama, nexus-runtime licence_gate tests incl. pool_exclude_only_optional_composite_parts (real v2.1 composite built in the test)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 0 (tests); exit code 0; duration 1.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4233c8d5464e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_201958Z_licence_4233c8d`
