# 2026-12-02_062456Z_docs-roadmap_dc2f293 — Docs checks after the Rust-first rework of the MDC plan

- **Date (UTC) / duration:** 2026-12-02T06:24:56Z / 1.8 s
- **Requested by / task or thread:** thread: Plan multi-GPU and alternative language runtimes
- **Commit / branch / PR:** dc2f2931a26ab6d7f971586041861304d6b464ef / 457
- **Area / components under test:** docs-roadmap (unit test)
- **Machine:** cloud container

## What was tested and why

Master roadmap index, inventory freshness and docs tests after adding MDC section 3.5 and MDC-19 and deferring the ALR plan.

## How it was run

python3 -I scripts/master-roadmap-check.py; python3 -I scripts/master-roadmap-inventory.py --check; python3 -I scripts/docs-tests.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 1.8 s.

## Failures and analysis

test_t1_f20_02_docs_features_seven_sections already fails on main; untouched by this docs-only change.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

Check out commit `dc2f2931a26a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_062456Z_docs-roadmap_dc2f293`
