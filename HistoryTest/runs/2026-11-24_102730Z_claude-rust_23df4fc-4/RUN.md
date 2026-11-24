# 2026-11-24_102730Z_claude-rust_23df4fc-4 — NSIS and MSI from a clean tree on Windows with the bundled services and gateway

- **Date (UTC) / duration:** 2026-11-24T10:27:30Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: Windows run of desktop phases 7-10 on the owner's PC
- **Commit / branch / PR:** 23df4fc9f0fa9b3a423a7eeacd4e2ac46dbc1a34 / main (PR #19 merged)
- **Area / components under test:** claude-rust (build test)
- **Machine:** user PC (Windows)

## What was tested and why

Second attempt after npm ci in claude-rust: build the installers, check SHA256SUMS, list their contents with 7-Zip without installing, check they are unsigned.

## How it was run

On the owner's Windows PC, in a detached git worktree of 23df4fc (main after PR #19) at %TEMP%\nexus-wt-23df4fc; the owner's own checkout was only fetched, never changed, and the worktree was removed afterwards. Run by a Claude Code session on the PC through Remote Control, which reported back in writing (artifacts/). Start time: when the session was started; the PC did not report clock times. npm ci --ignore-scripts in claude-rust (Tauri CLI 2.12.4); node claude-rust\scripts\package.mjs --out %TEMP%\nexus-pkg-23df4fc --bundles nsis,msi --services target\release; SHA256SUMS check; 7z l on both; Get-AuthenticodeSignature.

Only a written report of this run is available here: the raw logs are not in this folder.

Collected from `written report from the Claude Code session on the owner's Windows PC (Remote Control); raw logs stayed there` on 2026-11-24T10:44:15Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Exit 0, clean tree, manifest commit 23df4fc, no updater, signed false. nexus-desktop_0.1.0_x64-setup.exe 35,425,642 bytes sha256 0a11daee7f4d06238c116ee35102d7669170f7a2d7160f3e9a827ecf536656be; nexus-desktop_0.1.0_x64_en-US.msi 51,724,288 bytes sha256 e2fa78720d9d5b954579041985abb23fef38f51f88eff748e430e3ec0ffef2cf. SHA256SUMS 4 of 4 match. Both hold the app, bin\nexus-proxy.exe, bin\nexus-runtime.exe, gateway\nexus-gateway.exe, gateway.js, gateway-packages.json, THIRD-PARTY-NOTICES.txt and re2.wasm. Both NotSigned (expected until the owner's certificate). Nothing was installed or started.

passed 4, failed 0, skipped not counted.

## Failures and analysis

None.

## Verdict: pass

Build exit 0, hashes match, contents complete, unsigned as expected.

## How to reproduce

cd claude-rust; npm ci --ignore-scripts; cd ..; node claude-rust\scripts\package.mjs --out <dir> --bundles nsis,msi --services target\release

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-23df4fc.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_102730Z_claude-rust_23df4fc-4`
