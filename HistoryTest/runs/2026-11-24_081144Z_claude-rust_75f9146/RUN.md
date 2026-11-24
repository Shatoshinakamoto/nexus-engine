# 2026-11-24_081144Z_claude-rust_75f9146 — Tauri deb from a clean tree with npm run as npm-cli.js (no shell)

- **Date (UTC) / duration:** 2026-11-24T08:11:44Z / 186.1 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: npm without a shell in package.mjs
- **Commit / branch / PR:** 75f91467294ee9de80326ad5b93c7de1d151727a / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

package.mjs after the DEP0190 fix: the interface build runs as node npm-cli.js run build, every child process without a shell; deb with gateway and services, manifest, SHA256SUMS and SBOM.

## How it was run

node claude-rust/scripts/package.mjs --out <folder> --bundles deb --services target/release (clean tree).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 186.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node claude-rust/scripts/package.mjs --out /tmp/out --bundles deb --services target/release

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/out-r/SHA256SUMS`: result file
- `results/out-r/nexus-desktop-0.1.0.cdx.json`: result file
- `results/out-r/package-manifest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_081144Z_claude-rust_75f9146`
