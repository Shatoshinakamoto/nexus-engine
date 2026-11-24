# 2026-11-23_192235Z_security-scan_4eeb097 — gitleaks over the branch's commits

- **Date (UTC) / duration:** 2026-11-23T19:22:35Z / 4.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: Tauri app)
- **Commit / branch / PR:** 4eeb097aade8bd919c5779a147a3adcd9aa31360 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

No secrets in any commit this branch adds to main (the plan, claude-ui, claude-electron, claude-rust, docs, HistoryTest).

## How it was run

gitleaks git --log-opts=origin/main..HEAD with the repository's .gitleaksignore (one reviewed false positive in claude-rust/parity/fixtures.json line 10, see docs/files/gitleaks-ignore.md); findings redacted in the report.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4eeb097aade8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gitleaks-branch.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_192235Z_security-scan_4eeb097`
