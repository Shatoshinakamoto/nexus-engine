# 2026-11-24_075427Z_claude-rust_fe2b6a8 — Windows NSIS and MSI installers of NEXUS Desktop from a clean tree, checked without installing

- **Date (UTC) / duration:** 2026-11-24T07:54:27Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: step N3, Windows installers
- **Commit / branch / PR:** fe2b6a86a7f22593ee708f9b4e02f1cc98a8d01f / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (build test)
- **Machine:** user PC (Windows)

## What was tested and why

Step N3 on the owner's Windows 11 PC: rustfmt, clippy -D warnings, core (123), parity (12) and app (8) tests, release build of the services, then package.mjs --bundles nsis,msi --services: manifest, SHA256SUMS, contents of both installers (7-Zip), the single-executable gateway started once, and the Authenticode state (NotSigned, as expected before N4).

## How it was run

Remote Control session in a detached git worktree at the commit; no install, no launch, owner's checkout untouched. Report sent as text and archived here.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 143, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

git worktree add --detach %TEMP%\wt <commit>; npm ci (root, claude-ui, claude-rust); cargo test -p claude-rust-core -p claude-rust; cargo build --release -p nexus-proxy -p nexus-runtime; node claude-rust\scripts\package.mjs --out %TEMP%\out --bundles nsis,msi --services target\release

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/n3-pc-report.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_075427Z_claude-rust_fe2b6a8`
