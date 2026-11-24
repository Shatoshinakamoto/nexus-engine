# 2026-11-23_205302Z_security-scan_1a29e77 — Newest releases and deprecation notices of the 18 packages bundled into the MCP gateway

- **Date (UTC) / duration:** 2026-11-23T20:53:02Z / 5.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** 1a29e7721d971c573e2ec4f8696b9fdc560d53d6 (plus uncommitted changes) / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Whether each package inside gateway.js (gateway-packages.json of the bundle built at 1a29e77, claude-rust/target/release/gateway) is at its newest stable release on the npm registry and whether the registry marks it deprecated (CLAUDE.md section 2: prefer the latest stable, avoid abandoned packages). A report, not a gate: a package held back by a parent's version range is expected.

## How it was run

python3 -I check_npm_latest.py (in artifacts/) runs npm view <name>@<version> --json for each package against registry.npmjs.org and picks dist-tags.latest, time.<version> and deprecated from the answer; nothing is installed. The first attempt a minute earlier asked npm for three fields at once, got a bare value back, crashed and left no results file, so the recorder kept nothing (recorded afterwards as invalid).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 5.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1a29e7721d97` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check_npm_latest.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_205302Z_security-scan_1a29e77`
