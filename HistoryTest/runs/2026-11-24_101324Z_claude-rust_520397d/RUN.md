# 2026-11-24_101324Z_claude-rust_520397d — deb from a clean tree with the phase 7-10 interface and bundled services

- **Date (UTC) / duration:** 2026-11-24T10:13:24Z / 224.9 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: desktop phases 7-10, installed app
- **Commit / branch / PR:** 520397db5dd49680b7915197e0a593522a29087c / PR #19
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

package.mjs builds the interface and the Tauri app in release mode and makes the deb with the gateway and services; then sha256sum -c of its SHA256SUMS.

## How it was run

node claude-rust/scripts/package.mjs --out <dir> --bundles deb --services target/release; sha256sum -c SHA256SUMS.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 224.9 s.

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
- `results/out-r/package-manifest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_101324Z_claude-rust_520397d`
