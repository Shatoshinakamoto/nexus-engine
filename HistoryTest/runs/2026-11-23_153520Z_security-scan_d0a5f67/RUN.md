# 2026-11-23_153520Z_security-scan_d0a5f67 — Hidden Unicode scan (bidi controls, separators, zero-width, BOM)

- **Date (UTC) / duration:** 2026-11-23T15:35:20Z / 0.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron docs step)
- **Commit / branch / PR:** d0a5f6710aefe270882a9bd03452767264dc292b / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Checks that no text file in the new desktop folders, docs, scripts or HistoryTest holds characters that hide or reorder text in editors and review tools (CWE-451, Trojan Source class). Made after a test file was found holding raw U+202E, U+2066, U+2069 and U+2028; fixed in d0a5f67.

## How it was run

python3 -I hidden-unicode-scan.py claude-ui claude-electron docs scripts HistoryTest (the script is in artifacts/; skips node_modules, dist, build). Exit 1 when any file matches.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I artifacts/hidden-unicode-scan.py claude-ui claude-electron docs scripts HistoryTest

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/hidden-unicode-scan.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_153520Z_security-scan_d0a5f67`
