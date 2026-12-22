# 2026-12-22_120307Z_sites2-checker_74d2846 — sites2 prototype: the static checker refuses 44 broken copies, two of them with automatic deployment switched on or remo

- **Date (UTC) / duration:** 2026-12-22T12:03:07Z / 4.9 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** 74d28468c4664ac45b3116c8b1ad0a70b18f0559 (plus uncommitted changes) / PR 529
- **Area / components under test:** sites2-checker (unit test)
- **Machine:** cloud container

## What was tested and why

Whether sites2/tools/check.mjs still catches every kind of broken site it is meant to, after two cases were added: a copy whose host settings switch automatic Git deployments on, and a copy with the setting removed. The other 42 cases are those of run 2026-12-22_113319Z_sites2-checker_ec0ad64.

## How it was run

Working tree on top of the named commit. node sites2/tools/test-check.mjs copies sites2/ to a scratch folder made with mkdtemp, links the rest of the repository beside it, and runs the copied checker on the clean copy (must exit 0) and on each of 44 broken copies (must exit 1 with the expected message). The real sites2/ folder is never written. No network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

45 of 45 cases passed: the clean copy was accepted and each of the 44 broken copies was refused with the expected message. One line per case in logs/output.log.

passed 45, failed 0, skipped 0; exit code 0; duration 4.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node sites2/tools/test-check.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_120307Z_sites2-checker_74d2846`
