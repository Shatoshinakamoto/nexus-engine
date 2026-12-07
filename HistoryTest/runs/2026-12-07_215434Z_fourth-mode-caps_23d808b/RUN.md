# 2026-12-07_215434Z_fourth-mode-caps_23d808b — Fourth mode contract tests: + cognitive workspace (evidence run)

- **Date (UTC) / duration:** 2026-12-07T21:54:34Z / 93.7 s
- **Requested by / task or thread:** Claude (roadmap thread)
- **Commit / branch / PR:** 23d808b7a9f35222ea9aaa07d689d7620704979f / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

All fourth mode contract tests in four crates incl. the new cognitive workspace (branchable SQLite DB + KV anchors, library and HTTP), plus nexus-airlock and the nexus-runtime lib suite

## How it was run

cargo test in the Linux cloud container (debug profile, no debug info)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1097, failed 0, skipped 4 (tests); exit code 0; duration 93.7 s.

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
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_215434Z_fourth-mode-caps_23d808b`
