# 2026-11-28_134857Z_w4-e2e-4tier_3534a17 — 4-tier Python E2E suite on a release build

- **Date (UTC) / duration:** 2026-11-28T13:48:57Z / not recorded
- **Requested by / task or thread:** real-run W4
- **Commit / branch / PR:** 3534a176552db75ff696193fcfe923031f14b03f / claude/project-thread-lxmm9h
- **Area / components under test:** w4-e2e-4tier (e2e test)
- **Machine:** cloud container

## What was tested and why

tests/e2e/run_e2e.py --all after cargo build --release --workspace and npm ci/build.

## How it was run

python3 tests/e2e/run_e2e.py --all --json-report ...

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

234 of 234 pass. Before a one-line comment fix in research/merge-reference/merge_reference.py (the text 'no eval (' matched the weak-crypto scan), T2-F20-02 failed (233/234).

passed 234, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

all pass

## How to reproduce

make e2e

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/e2e-4tier.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_134857Z_w4-e2e-4tier_3534a17`
