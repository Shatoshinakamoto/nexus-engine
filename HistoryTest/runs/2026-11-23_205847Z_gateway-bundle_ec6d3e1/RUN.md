# 2026-11-23_205847Z_gateway-bundle_ec6d3e1 — Gateway bundle script tests (9 tests)

- **Date (UTC) / duration:** 2026-11-23T20:58:47Z / 11.8 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** ec6d3e1fd6d4817c80d48acfa82da27dd1f0531a / claude/project-thread-4nhwej
- **Area / components under test:** gateway-bundle (unit test)
- **Machine:** cloud container

## What was tested and why

scripts/build-gateway-bundle.test.mjs at the hardening commit: the usage line; the repository root, packages/, node_modules/ and .git/ refused with nothing created; a non-empty folder refused with its file unchanged; a symbolic link refused; ESBUILD_BINARY_PATH refused before esbuild loads; the four files, their SHA-256 lines, every bundled package at its locked version with its integrity hash, the notices, no source map and no path of the build machine; byte-identical files from two builds; and the bundle run alone from a temporary folder (no node_modules above it, only PATH and the gateway's variables) with the echo MCP server: health, token refused when missing or wrong, the tool list, a tool call, the argument check (422), its node:sqlite state file, a stop on SIGTERM.

## How it was run

node --test scripts/build-gateway-bundle.test.mjs from the repository root, after npm ci --ignore-scripts there.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 11.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ec6d3e1fd6d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_205847Z_gateway-bundle_ec6d3e1`
