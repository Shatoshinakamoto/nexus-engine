# 2026-11-23_201231Z_security-scan_0a5d877 — gitleaks over the branch's commits with and without the ignore list: only the reviewed finding?

- **Date (UTC) / duration:** 2026-11-23T20:12:31Z / 10.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: final scans before push
- **Commit / branch / PR:** 0a5d877fe2f5f0aac52e9590999cf4063d9fc5e7 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Whether .gitleaksignore hides only the reviewed finding (claude-rust/parity/fixtures.json line 10, docs/files/gitleaks-ignore.md) in a scan of the branch's commits, and whether its entry, written without a commit, hides that finding in every commit. Replaces 2026-11-23_200018Z_security-scan_0a5d877, whose check did not turn the list off: gitleaks 8.30.1 always reads .gitleaksignore from the folder it scans (cmd/root.go, lines 317 to 319), and checks the commit-less fingerprint file:rule:line before the one with the commit (detect/detect.go, lines 712 to 725).

## How it was run

artifacts/check_gitleaks_ignore.py <gitleaks> git: a clone of the repository made with --no-checkout --shared (no working files, so no .gitleaksignore), then gitleaks 8.30.1 git --log-opts=<origin/main>..<HEAD> --redact on that clone twice: with --gitleaks-ignore-path set to the repository's .gitleaksignore (must find nothing) and with /nonexistent (must find at least one finding, every one a listed entry).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 10.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0a5d877fe2f5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_gitleaks_ignore.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_201231Z_security-scan_0a5d877`
