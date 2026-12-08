# 2026-12-08_031912Z_fourth-mode-caps_86c869f — FM-V evidence: all TEST_FILES incl. Domain VII part 2 (SQLite-NX)

- **Date (UTC) / duration:** 2026-12-08T03:19:12Z / 240.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 86c869f792157c076cbb0dfdd4ad1fb2cc0c6bd0 (plus uncommitted changes) / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

All fourth-mode CAP contract test files (17) in one run, incl. Domain VII batch 1+2 (cursors, DP, embedders, entities, compaction, views, IVF mmap, media, migrations, git, multi-twin, watchdogs, zstd, replay, capsule) and airlock/packer additions.

## How it was run

One cargo test command per TEST_FILES entry, --test-threads=1, nexus-store with --features sqlite-nx.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 520, failed 0, skipped 0 (tests); exit code 0; duration 240.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `86c869f79215` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_031912Z_fourth-mode-caps_86c869f`
