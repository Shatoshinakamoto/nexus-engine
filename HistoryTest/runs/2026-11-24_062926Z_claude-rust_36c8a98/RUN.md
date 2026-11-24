# 2026-11-24_062926Z_claude-rust_36c8a98 — Tauri installers (deb, rpm) from a clean tree with the gateway and service programs

- **Date (UTC) / duration:** 2026-11-24T06:29:26Z / 181.0 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 5, packaging and release
- **Commit / branch / PR:** 36c8a98221f2e034ff618922a14139100e183adc / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

claude-rust/scripts/package.mjs end to end: UI build, gateway bundle, service check, Tauri CLI with the generated bundle overlay, renamed installers, package-manifest.json, SHA256SUMS and the CycloneDX SBOM. Unsigned.

## How it was run

node claude-rust/scripts/package.mjs --out <folder> --bundles deb,rpm --services target/release (no --allow-dirty).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 181.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node claude-rust/scripts/package.mjs --out /tmp/out-tauri --bundles deb,rpm --services target/release

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tauri-r/SHA256SUMS`: result file
- `results/tauri-r/nexus-desktop-tauri-1.0.0.cdx.json`: result file
- `results/tauri-r/package-manifest.json`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_062926Z_claude-rust_36c8a98`
