# 2026-11-23_192239Z_security-scan_4eeb097 — No hidden or reordering characters in claude-rust

- **Date (UTC) / duration:** 2026-11-23T19:22:39Z / 0.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: Tauri app)
- **Commit / branch / PR:** 4eeb097aade8bd919c5779a147a3adcd9aa31360 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

No bidirectional controls, zero-width characters, line or paragraph separators or BOM in the claude-rust sources, tests, scripts, configuration, parity fixtures and its command page (CWE-451, Trojan Source).

## How it was run

python3 -I hidden-unicode-scan.py over the listed folders and files (the script is in artifacts/; it skips node_modules, dist, build). Exit 1 when any file matches.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4eeb097aade8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/hidden-unicode-scan.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_192239Z_security-scan_4eeb097`
