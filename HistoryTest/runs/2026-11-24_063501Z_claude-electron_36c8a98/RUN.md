# 2026-11-24_063501Z_claude-electron_36c8a98 — Electron installer (deb) with fuses, from a clean tree with the service programs

- **Date (UTC) / duration:** 2026-11-24T06:35:01Z / 2.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 5, packaging and release
- **Commit / branch / PR:** 36c8a98221f2e034ff618922a14139100e183adc (plus uncommitted changes) / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (build test)
- **Machine:** cloud container

## What was tested and why

npm run build:ui, npm run build, then scripts/package.mjs: build/ checked against build/manifest.json, electron-builder with the section 9.3 fuses, fuse wire read back, package-manifest.json, SHA256SUMS and the CycloneDX SBOM. Unsigned. The log is checked for electron-builder's warning about downloads without a checksum.

## How it was run

In claude-electron: npm run build:ui && npm run build && node scripts/package.mjs --out <folder> --targets deb --services ../target/release (no --allow-dirty).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 2.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

cd claude-electron && npm run build:ui && npm run build && node scripts/package.mjs --out /tmp/out-electron --targets deb --services ../target/release

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_063501Z_claude-electron_36c8a98`
