# 2026-11-23_200818Z_security-scan_0a5d877 — Hidden and bidirectional characters, fixed scanner with controls, four archived scanner copies known

- **Date (UTC) / duration:** 2026-11-23T20:08:18Z / 0.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: final scans before push
- **Commit / branch / PR:** 0a5d877fe2f5f0aac52e9590999cf4063d9fc5e7 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Whether any text file of the three desktop folders, docs/, scripts/, HistoryTest/ and the attribute and ignore files holds bidirectional controls, line or paragraph separators, zero-width characters or a byte order mark (CWE-451). Replaces 200022Z and 200151Z, whose scanner copies held such characters in their own pattern. The four archived scanner copies (153520Z, 192239Z, 200022Z, 200151Z) cannot change (append-only archive) and are named as known, reviewed files; any other hit fails.

## How it was run

artifacts/hidden_scan_controls.py runs artifacts/hidden_unicode_scan.py: first three controls in a temporary folder (a file with U+202E and U+FEFF must fail, the same file as --known must pass, a missing path must stop the scan), then the scanner over itself, then the scan with --known for the four copies. The scanner builds its pattern with chr() and checks it before scanning.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0a5d877fe2f5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/hidden_scan_controls.py`: other evidence
- `artifacts/hidden_unicode_scan.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_200818Z_security-scan_0a5d877`
