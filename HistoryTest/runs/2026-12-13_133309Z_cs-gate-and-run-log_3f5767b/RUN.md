# 2026-12-13_133309Z_cs-gate-and-run-log_3f5767b — Unit tests: broad-screen rule name, catdb fit-to-gate, refused Run in sandbox logged

- **Date (UTC) / duration:** 2026-12-13T13:33:09Z / 102.6 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 3f5767ba44f6cb87710a60c652b1952e8e9c0e9f (plus uncommitted changes) / not recorded
- **Area / components under test:** cs-gate-and-run-log (unit test)
- **Machine:** cloud container

## What was tested and why

media_content_gate (broad-only refusal named ms-child-safety-broad-screen, locked core unchanged), catdb_routes fit_to_gate/split_block, nxdb_routes, media_produce (release lib tests); claude-rust bridge code_run tests (refused Run in sandbox writes an activity-log entry, AU-2).

## How it was run

cargo test --release -p nexus-runtime --lib -- catdb_routes media_content_gate media_produce nxdb_routes; cargo test -p claude-rust code_run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 40, failed 0, skipped 1 (tests); exit code 0; duration 102.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

same commands

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_133309Z_cs-gate-and-run-log_3f5767b`
