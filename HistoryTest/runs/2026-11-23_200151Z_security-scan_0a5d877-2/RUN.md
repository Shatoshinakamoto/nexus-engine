# 2026-11-23_200151Z_security-scan_0a5d877-2 — gitleaks over the parity folder with the ignore list

- **Date (UTC) / duration:** 2026-11-23T20:01:51Z / 1.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: final scans before push
- **Commit / branch / PR:** 0a5d877fe2f5f0aac52e9590999cf4063d9fc5e7 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Folder scan of the tracked claude-rust/parity folder, the one place with a reviewed gitleaks false positive, with the repository's .gitleaksignore (docs/files/gitleaks-ignore.md). A folder scan, unlike a scan of the commits, reports that line.

## How it was run

gitleaks 8.30.1 dir claude-rust/parity --redact, started from the repository root so that .gitleaksignore is read; the JSON report (redacted) is in results/.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0a5d877fe2f5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gitleaks-parity-dir.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_200151Z_security-scan_0a5d877-2`
