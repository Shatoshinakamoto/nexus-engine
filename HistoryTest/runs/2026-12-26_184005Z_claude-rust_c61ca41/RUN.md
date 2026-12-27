# 2026-12-26_184005Z_claude-rust_c61ca41 — First-run setup suggests the engine built in the same checkout

- **Date (UTC) / duration:** 2026-12-26T18:40:05Z / not recorded
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** c61ca415a2ebe04d42c842e9dc245b14eb5783de / claude/engine-pc-records-1798302412
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

PRC-77: an app built from a checkout offers the engine built there. The folder is not searched before the person presses the button, an installed app offers nothing, and a folder that lacks part of the sources is not offered.

## How it was run

Linux cloud container. All tests of claude-rust/core (cargo test, debug build) with real temporary folders, and the browser test of the interface with demo data (Chromium, light and dark). The packaged app was not opened.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

claude-rust/core 863 passed, 20 ignored (they need a real machine or service). Browser test 397 passed, accessibility checks included. The unit tests of claude-ui (811 passed) ran before a last one-line repair in Setup.tsx that the type check had found; the type check and the browser test ran after it.

passed 1260, failed 0, skipped 20.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

See command.txt.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/light-setup-find-nexus.png`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/core.log`: log of the run
- `logs/uismoke.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_184005Z_claude-rust_c61ca41`
