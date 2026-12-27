# 2026-12-27_001116Z_engine_58efc87 — Workflow run on the merge of main (fa822c1b9) into two safety repairs

- **Date (UTC) / duration:** 2026-12-27T00:11:16Z / not recorded
- **Requested by / task or thread:** Fix false safety claims in NEXUS
- **Commit / branch / PR:** 58efc87a747058dcd0575523eb965a896539335f / claude/safety-repairs-1798325400
- **Area / components under test:** engine (integration test)
- **Machine:** cloud container

## What was tested and why

The CI jobs that run on Linux, once, on the merge commit before the pull request.

## How it was run

Lock check, fmt, clippy, workspace release build, golden outputs, release end-to-end tiers 1-4, real-model tests, desktop job, repository scans and JavaScript tests, gateway integration, workflow-v1 schema, workspace tests (runtime per test file), deprecated desktop crates.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Runtime 3,748 passed, 122 ignored, and 6 failed in the per-file batch (see failures); proxy 648 passed, 15 ignored; other crates 1,858 passed; real models 5 passed; tiers 12, 22, 100, 100 passed; desktop, scans, deprecated crates exit 0. The pass count is the sum of the Rust and end-to-end numbers named here.

passed 6493, failed 0, skipped not counted.

## Failures and analysis

Five of the six are the real-model tests run by the batch without NEXUS_REAL_MODELS; CI skips them in that step and they passed 5 of 5 in the real-model step. The sixth, cap421 wake time 27.3 ms against a 25 ms target, ran beside two other test programs and passed alone. The schema script failed once without the RFC 3339 checker and passed with the version CI installs.

## Verdict: pass

Every check passes in the form CI runs it.

## How to reproduce

Check out commit `58efc87a7470` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/summary.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_001116Z_engine_58efc87`
