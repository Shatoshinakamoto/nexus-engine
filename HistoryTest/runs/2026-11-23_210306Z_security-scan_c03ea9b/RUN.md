# 2026-11-23_210306Z_security-scan_c03ea9b — Hidden and bidirectional characters at the records commit, with controls

- **Date (UTC) / duration:** 2026-11-23T21:03:06Z / 0.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway: last checks before push
- **Commit / branch / PR:** c03ea9bd3146b8652d1cc639bdf913e7d10b1f36 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

The scan of the hardening commit ec6d3e1 again, on the commit that adds its recorded runs and their links in the docs (CWE-451): the three desktop folders, docs/, scripts/, HistoryTest/ and the attribute and ignore files; the four archived scanner copies are known, reviewed files.

## How it was run

artifacts/hidden_scan_controls.py with artifacts/hidden_unicode_scan.py: three controls, the scanner over itself, then the scan with --known for the four copies.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c03ea9bd3146` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/hidden_scan_controls.py`: other evidence
- `artifacts/hidden_unicode_scan.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_210306Z_security-scan_c03ea9b`
