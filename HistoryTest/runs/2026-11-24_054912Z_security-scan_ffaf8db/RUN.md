# 2026-11-24_054912Z_security-scan_ffaf8db — Hidden and bidirectional characters at the Windows-fix records commit ffaf8db, with controls

- **Date (UTC) / duration:** 2026-11-24T05:49:12Z / 2.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows checks of PR 4, last checks before push
- **Commit / branch / PR:** ffaf8db3057e364d14e010b4d9aba04ba870342f / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Trojan-source characters (bidirectional controls, zero-width characters, line and paragraph separators, the byte order mark) in the three desktop folders (with the paged confirmations and the approvals inbox), docs/, scripts/, HistoryTest/ and the attribute and ignore files (CWE-451); the four archived scanner copies are known, reviewed files.

## How it was run

artifacts/hidden_scan_controls.py with artifacts/hidden_unicode_scan.py: three controls, the scanner over itself, then the scan with --known for the four copies.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ffaf8db3057e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/hidden_scan_controls.py`: other evidence
- `artifacts/hidden_unicode_scan.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_054912Z_security-scan_ffaf8db`
