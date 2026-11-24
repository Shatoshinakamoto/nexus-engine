# 2026-11-23_201735Z_security-scan_f28c843 — Hidden and bidirectional characters after the doc fixes, with controls

- **Date (UTC) / duration:** 2026-11-23T20:17:35Z / 0.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: last checks before push
- **Commit / branch / PR:** f28c8436775ecf7a1550d834fae8e8aad5975527 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

The scan of 2026-11-23_200818Z_security-scan_0a5d877 again, on the commit that fixed the docs after it (CWE-451): the three desktop folders, docs/, scripts/, HistoryTest/ and the attribute and ignore files; the four archived scanner copies are known, reviewed files.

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

Check out commit `f28c8436775e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/hidden_scan_controls.py`: other evidence
- `artifacts/hidden_unicode_scan.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_201735Z_security-scan_f28c843`
