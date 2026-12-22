# 2026-12-22_151053Z_runtime-media-plan_27b659c — SD-Turbo streamed load, sliced attention and planner hook: full crate suite, a real picture request, repository checks, 

- **Date (UTC) / duration:** 2026-12-22T15:10:53Z / 77.2 s
- **Requested by / task or thread:** thread: Bring LTX Desktop ideas into NEXUS (LTX-E28, LTX-E29, LTX-E30)
- **Commit / branch / PR:** 27b659c46e248dfefc56df0266ddfa94c4f3b768 / not recorded
- **Area / components under test:** runtime-media-plan (integration test)
- **Machine:** cloud container

## What was tested and why

The changed SD-Turbo loader and attention kernel, the media job planner with its new law, the opt-in hook around real picture requests, and the whole tree after merging main. Four parts: (1) every library, program and integration test of nexus-runtime in a debug build; (2) clippy on all its targets with warnings as errors, rustc 1.100.1; (3) the optimised build: all library tests, one real SD-Turbo request through the planner hook compared with the plain path, and the live plan route; (4) this command: format, script tests, repository checks, end-to-end tiers 1 and 2.

## How it was run

Parts 1 and 2 ran on commit 8297ee4a, part 3 on 37e08d01 (8297ee4a merged with main), part 4 on the commit named above. Between them my Rust files changed only in four comment lines; the other Rust differences are other threads' work on main. Model for part 3: SD-Turbo from scripts/real/fetch_models.py. Before part 4: cargo build --release of nexus-proxy, nexus-runtime, nexus-ollama, nexus-ir and nexus-ternary, npm run build, and the weight compiler's .venv.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Part 1: 3,458 passed, 19 failed, 120 ignored. 14 of the 19 were refused by the runtime's own free-disk floor (10 to 16 GiB; the machine had 5 GiB free) and passed when run again with 37 GiB free (log full-suite-rerun-with-free-disk.log). The other 5 (fourth_mode_ix_x_real) need downloaded chat models that are not on this machine. Part 2: no warnings. Part 3: 1,607 library tests pass; the real request passes (cold 256 pixel picture through the hook 20.4 s, same pixels as the plain path); the route test passes. Part 4: see the output.

passed 3472, failed 0, skipped 125; exit code 0; duration 77.2 s.

## Failures and analysis

End-to-end check T1-F20-04 failed once in part 3: the headers of four of my files named their security standards after the first 1,500 characters. Fixed with one comment line per file, then both tiers pass. The 5 tests that need chat models were not run. Not run at all: the test suite and clippy of the other crates of the workspace, and anything on Windows.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the scripts saved in logs/ from the repository root after the builds named above; part 1 is: cargo test --locked -p nexus-runtime --lib --bins --tests --no-fail-fast

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/clippy-nexus-runtime.log`: log of the run
- `logs/engine-e28.sh`: log of the run
- `logs/final-checks.sh`: log of the run
- `logs/full-suite-debug.log`: log of the run
- `logs/full-suite-rerun-with-free-disk.log`: log of the run
- `logs/output.log`: log of the run
- `logs/release-evidence-37e08d01.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_151053Z_runtime-media-plan_27b659c`
