# 2026-11-24_080346Z_claude-rust_d5ef7d4 — Tauri deb and rpm from a clean tree after the Electron shell was removed (SBOM with --shell tauri only)

- **Date (UTC) / duration:** 2026-11-24T08:03:46Z / 194.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: universal app step N5, Electron shell removed
- **Commit / branch / PR:** d5ef7d42a8a646c68aed38d3aa32132b789048a5 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** cloud container

## What was tested and why

claude-rust/scripts/package.mjs after step N2: installers nexus-desktop_<v>_<arch>.deb and nexus-desktop-<v>-1.<arch>.rpm, program /usr/bin/nexus-desktop, manifest identifier read from tauri.conf.json, SBOM nexus-desktop-<v>.cdx.json, bundled gateway and services. Unsigned.

## How it was run

node claude-rust/scripts/package.mjs --out <folder> --bundles deb,rpm --services target/release (no --allow-dirty); rpmbuild present.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 194.5 s.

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
- `results/out-r/nexus-desktop-0.1.0.cdx.json`: result file
- `results/out-r/package-manifest.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_080346Z_claude-rust_d5ef7d4`
