# 2026-11-23_204357Z_claude-rust_1a29e77 — MCP gateway bundle build (18 locked packages) beside the claude-rust release binary

- **Date (UTC) / duration:** 2026-11-23T20:43:57Z / 0.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4, MCP gateway
- **Commit / branch / PR:** 1a29e7721d971c573e2ec4f8696b9fdc560d53d6 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

scripts/build-gateway-bundle.mjs bundles packages/mcp-gateway (entry src/host/service.ts) into one CommonJS gateway.js for Node 22 with re2.wasm, gateway-packages.json and THIRD-PARTY-NOTICES.txt. The build fails unless every bundled file is gateway source or a package that the root package-lock.json records, installed at exactly the recorded version (SLSA build integrity, NIST SI-7). The SHA-256 of the four files are printed and compared with the earlier development builds (gateway.js 9d127de1...) to show the build is reproducible.

## How it was run

node scripts/build-gateway-bundle.mjs claude-rust/target/release/gateway from the repository root, after npm ci --ignore-scripts in the root (packages from the root package-lock.json). The output folder is new; the script writes nothing else.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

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
- `results/gateway-packages.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_204357Z_claude-rust_1a29e77`
