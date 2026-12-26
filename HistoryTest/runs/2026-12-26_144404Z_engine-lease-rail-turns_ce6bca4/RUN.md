# 2026-12-26_144404Z_engine-lease-rail-turns_ce6bca4 — Person first queue, nexus rail and durable turns: library, process and interface tests

- **Date (UTC) / duration:** 2026-12-26T14:44:04Z / 211.3 s
- **Requested by / task or thread:** Sheprd plan rows SHP-17, SHP-8, SHP-11
- **Commit / branch / PR:** ce6bca443b5675fab3980a8bdf41e35c3b9e386b / claude/shp-eng-lease
- **Area / components under test:** engine-lease-rail-turns (unit test)
- **Machine:** cloud container

## What was tested and why

SHP-17 (person first on shared resources), SHP-8 (nexus rail and the Test rail panel) and SHP-11 (turns held after a crash): the whole claude-rust-core library, three test files that start and kill the real programs, clippy, and the desktop interface.

## How it was run

Linux container, debug build, loopback servers inside the tests, no model and no GPU. shp8_rail contains 3 and shp11_durable_turns 1 helper tests that only act when another test starts them.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1489, failed 0, skipped 10; exit code 0; duration 211.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git checkout the commit, npm ci in claude-ui, then run the command from the repository root.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_144404Z_engine-lease-rail-turns_ce6bca4`
