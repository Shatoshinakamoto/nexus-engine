# 2026-11-28_132212Z_w5-media-consent_6e3f172 — W5 media safeguards and consent (D10)

- **Date (UTC) / duration:** 2026-11-28T13:22:12Z / 0.5 s
- **Requested by / task or thread:** w5-production-safeguards
- **Commit / branch / PR:** 6e3f172f279b1c1c5c98b897c39577eb84ec5093 / claude/project-thread-f10rc0
- **Area / components under test:** w5-media-consent (e2e test)
- **Machine:** cloud container

## What was tested and why

Nine media rules, presets, consent records, job gate, revocation, production consent check; deny and allow cases

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.5 s.

## Failures and analysis

Open findings W5-F3 (revocation never quarantines an output) and W5-F6 (child-safety and intimate-content rules block nothing: no content hook). All checks pass.

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

Check out commit `6e3f172f279b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_132212Z_w5-media-consent_6e3f172`
