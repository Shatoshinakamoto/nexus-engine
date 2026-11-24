# 2026-11-24_034654Z_claude-rust_582c3d0 — claude-rust core unit tests 40 times in a row, to show the two racing tests are fixed

- **Date (UTC) / duration:** 2026-11-24T03:46:54Z / 138.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, racing unit tests fixed
- **Commit / branch / PR:** 582c3d0f6ede7b0a1be0c5072469e1fefd00dd37 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Whether the occasional failures of spawn::tests::the_wizards_version_check_passes_no_secrets_and_is_bounded (failed in the recorded run 2026-11-24_033700Z_claude-rust_14fc234) and spawn::tests::checks_ports_and_versions (failed once in ten development runs) are gone: the whole suite of 130 tests, 40 times, on several threads as usual. The counts of this record are runs of the suite (40 passed, 0 failed), not single tests.

## How it was run

artifacts/loop40.sh from claude-rust: cargo test -p claude-rust-core --lib 40 times; one line per run, the full output of a failing run, exit 1 if any failed.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 40, failed 0, skipped not counted; exit code 0; duration 138.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `582c3d0f6ede` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/loop40.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_034654Z_claude-rust_582c3d0`
