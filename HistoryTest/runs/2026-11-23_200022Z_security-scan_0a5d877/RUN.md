# 2026-11-23_200022Z_security-scan_0a5d877 — Hidden and bidirectional characters in the desktop apps, docs, scripts and archive

- **Date (UTC) / duration:** 2026-11-23T20:00:22Z / 0.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: final scans before push
- **Commit / branch / PR:** 0a5d877fe2f5f0aac52e9590999cf4063d9fc5e7 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Whether any text file of the three desktop folders, docs/, scripts/, HistoryTest/ and the two attribute and ignore files holds bidirectional controls, line or paragraph separators, zero-width characters or a byte order mark (CWE-451). Repeats the 4eeb097 scan, whose scanner skipped file arguments, over a wider set.

## How it was run

artifacts/hidden_unicode_scan.py: files and folders given as arguments (folders walked, node_modules, dist, build, target and .git skipped; every argument must exist).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 0.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `0a5d877fe2f5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/hidden_unicode_scan.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_200022Z_security-scan_0a5d877`
