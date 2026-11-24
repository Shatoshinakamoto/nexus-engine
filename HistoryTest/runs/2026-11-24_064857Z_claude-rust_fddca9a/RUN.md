# 2026-11-24_064857Z_claude-rust_fddca9a — Tauri deb and rpm from a clean tree with the single-executable gateway

- **Date (UTC) / duration:** 2026-11-24T06:48:57Z / 185.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: universal app step N1, gateway without Node.js
- **Commit / branch / PR:** fddca9a78377f9373eb9d27b3b38745d0f14b7c3 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

claude-rust/scripts/package.mjs with the new build-gateway-sea.mjs step: gateway/nexus-gateway (Node.js inside), the services, manifest with gatewayProgram, SHA256SUMS and the SBOM with the Node.js runtime. Unsigned.

## How it was run

node claude-rust/scripts/package.mjs --out <folder> --bundles deb,rpm --services target/release (no --allow-dirty); rpmbuild present.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 185.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node claude-rust/scripts/package.mjs --out /tmp/out --bundles deb,rpm --services target/release

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/out-r/SHA256SUMS`: result file
- `results/out-r/nexus-desktop-tauri-0.1.0.cdx.json`: result file
- `results/out-r/package-manifest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_064857Z_claude-rust_fddca9a`
