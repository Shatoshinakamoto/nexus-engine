# 2026-11-23_205120Z_gateway-bundle_1a29e77 — Gateway bundle script tests (development run before the commit)

- **Date (UTC) / duration:** 2026-11-23T20:51:20Z / 11.6 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** 1a29e7721d971c573e2ec4f8696b9fdc560d53d6 (plus uncommitted changes) / claude/project-thread-4nhwej
- **Area / components under test:** gateway-bundle (unit test)
- **Machine:** cloud container

## What was tested and why

New tests of scripts/build-gateway-bundle.mjs after the hardening (ESBUILD_BINARY_PATH refused, locked esbuild version checked, .git refused, esbuild loaded through a file URL for Windows): refusals, the four output files, byte-identical builds, and the bundle run alone outside the repository with the echo MCP server. Uncommitted work.

## How it was run

node --test scripts/build-gateway-bundle.test.mjs from the repository root (Node 22.23.5), after npm ci --ignore-scripts.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 11.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1a29e7721d97` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_205120Z_gateway-bundle_1a29e77`
