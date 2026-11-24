# 2026-11-24_083711Z_claude-rust_7730df1 — Packaging script tests: code signing and update signing rules

- **Date (UTC) / duration:** 2026-11-24T08:37:11Z / 0.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: in-app update feed (plan 10.4)
- **Commit / branch / PR:** 7730df19e7f4600ecc93bdd93c3f7466d3645b23 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

signing.test.mjs (code signing, now without the update-key rule) and the new update-signing.test.mjs: no updater without options, a stray private key refused, half settings refused, https-only feeds without credentials, public key file format, link and size checks, overlay with createUpdaterArtifacts and requireSignedVersion and no dangerous switch.

## How it was run

npm test in claude-rust (node --test).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

npm --prefix claude-rust test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_083711Z_claude-rust_7730df1`
