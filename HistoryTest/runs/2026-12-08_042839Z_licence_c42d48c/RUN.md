# 2026-12-08_042839Z_licence_c42d48c — Licence registry: MNPL + ADR-056 flags

- **Date (UTC) / duration:** 2026-12-08T04:28:39Z / 1.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** c42d48cb6e989d940935d8de6a4e0c3ffce13da2 / claude/project-thread-s9djwn
- **Area / components under test:** licence (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-detect (registry JSON parse, SPDX_TABLE drift test, fingerprint per licence, MNPL detection case) and the Python registry/specification tests

## How it was run

cargo test -p nexus-detect; pytest on the three registry test files

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 198, failed 0, skipped 9 (tests); exit code 0; duration 1.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_042839Z_licence_c42d48c`
