# 2026-11-24_081500Z_security-scan_75f9146 — Hidden and bidirectional characters after steps N3 to N5 (Electron shell removed), with controls

- **Date (UTC) / duration:** 2026-11-24T08:15:00Z / 0.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: universal app steps N3 to N5
- **Commit / branch / PR:** 75f91467294ee9de80326ad5b93c7de1d151727a / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Trojan-source characters (bidirectional controls, zero-width characters, line and paragraph separators, the byte order mark) in the three desktop folders (with the package scripts and the SBOM script), docs/, scripts/, HistoryTest/, .github/ and the attribute and ignore files (CWE-451); the four archived scanner copies are known, reviewed files.

## How it was run

artifacts/hidden_scan_controls.py with artifacts/hidden_unicode_scan.py: three controls, the scanner over itself, then the scan with --known for the four copies.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 0.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `75f91467294e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/hidden_scan_controls.py`: other evidence
- `artifacts/hidden_unicode_scan.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_081500Z_security-scan_75f9146`
