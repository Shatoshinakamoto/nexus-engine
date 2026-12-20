# 2026-12-20_111038Z_embodb-acl_7ecf932 — EMB-PC-8 finding: embodb settings folder and embodb.json owner-only

- **Date (UTC) / duration:** 2026-12-20T11:10:38Z / 0.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7ecf932ba77395053febfbd97dc3fa452cac6f57 (plus uncommitted changes) / not recorded
- **Area / components under test:** embodb-acl (unit test)
- **Machine:** cloud container

## What was tested and why

Unit test that the runtime's embodb folder is 0700 and embodb.json 0600 after two saves, no temp left; Windows side checked by cargo check --target x86_64-pc-windows-gnu (compile only; PC recheck queued)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --lib embodb_routes

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_111038Z_embodb-acl_7ecf932`
