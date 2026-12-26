# 2026-12-26_142123Z_rust-workspace_e41fda3 — Whole Rust workspace and real-model tests

- **Date (UTC) / duration:** 2026-12-26T14:21:23Z / not recorded
- **Requested by / task or thread:** Fix Desktop RAM spike and model eject
- **Commit / branch / PR:** e41fda3cc91946b64c2482c3564e01783ec48663 (plus uncommitted changes) / claude/project-thread-b7mhkm
- **Area / components under test:** rust-workspace (unit test)
- **Machine:** cloud container

## What was tested and why

Every Rust test of the workspace (ci.yml rust job), split into parts, and the five real-model tests in release mode.

## How it was run

cargo test --locked --no-fail-fast per part; cargo test --release --test fourth_mode_ix_x_real with the pinned models.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Proxy 635 and rest of the workspace 5,419 passed in the first round. The 5 tests that failed there passed when repeated (logs re1, re2); real-model tests 5 of 5 (real.log). Total: 635 + 5,419 + 5 repeated = 6,059, plus the real-model tests counted separately.

passed 6059, failed 0, skipped 148.

## Failures and analysis

First round: 4 tests (desktop_routes 3, desktop_tasks_server 1) stopped at the 16 GB free-disk floor of the product because the build output had filled the disk; 1 proxy latency test measured 3.88 ms against its 2 ms limit while other builds used all processors. All are test-setup faults: they passed alone with free disk and a quiet processor.

## Verdict: pass

Every test passed, five of them on the second try for the stated reasons.

## How to reproduce

ci.yml, rust job

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/dep1.log`: log of the run
- `logs/dep2.log`: log of the run
- `logs/re1.log`: log of the run
- `logs/re2.log`: log of the run
- `logs/real.log`: log of the run
- `logs/tproxy.log`: log of the run
- `logs/ws.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142123Z_rust-workspace_e41fda3`
