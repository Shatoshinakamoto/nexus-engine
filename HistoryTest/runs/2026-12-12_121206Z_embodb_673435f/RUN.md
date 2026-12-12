# 2026-12-12_121206Z_embodb_673435f — nexus-embodb full suite after EMB-18b file journal + saga_record approval fix

- **Date (UTC) / duration:** 2026-12-12T12:12:06Z / 35.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 673435fd2843938095540f7300135e72a07c1c76 / not recorded
- **Area / components under test:** embodb (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-embodb tests incl. tests/saga_fs.rs (exact undo, conflict stop, approval gate, hostile paths, bench, MCP journal tools, saga_record refuses model self-approval)

## How it was run

CARGO_INCREMENTAL=0 cargo test -p nexus-embodb

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 73, failed 0, skipped 0 (tests); exit code 0; duration 35.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `673435fd2843` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_121206Z_embodb_673435f`
