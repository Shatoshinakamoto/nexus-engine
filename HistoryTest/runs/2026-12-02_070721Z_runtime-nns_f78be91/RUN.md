# 2026-12-02_070721Z_runtime-nns_f78be91 — nexus-runtime lib + nns_moe after merging main into PR #461; racy thalamus test fixed

- **Date (UTC) / duration:** 2026-12-02T07:07:21Z / 900.0 s
- **Requested by / task or thread:** Neuro-Synaptic runtime (NNS-9 part 2, post-merge of main)
- **Commit / branch / PR:** f78be91acf5df1813c457ba00a7b56e69aaf50ac / 461
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

Re-test after merging main (MPX-1..4 changed engine.rs, main.rs, lib.rs) into the NNS-9 part 2 branch.

## How it was run

cargo test --release -p nexus-runtime --lib; cargo test --release -p nexus-runtime --test nns_moe; cargo build --release -p nexus-runtime --bins at the merge commit. Then the fix to the racing test and cargo test --lib neuro_thalamus three times at this commit.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

At the merge commit: lib 891 passed, 1 failed (neuro_thalamus::tests::a_panicking_handler_is_contained: in_flight 1, expected 0), 3 ignored; nns_moe 9 passed; binaries build. After the fix: neuro_thalamus 6 passed in each of 3 runs.

passed 906, failed 1, skipped 3; duration 900.0 s.

## Failures and analysis

The failure is a race in the test, not product code: the handler sends its result before returning and the worker frees the in-flight slot right after, so the assert could run first. It passed in earlier runs. The test now waits (bounded, 5 s) for the slot.

## Verdict: pass

Only failure was a test race, fixed and re-run 3 times; everything else passed.

## How to reproduce

cargo test --release -p nexus-runtime --lib && cargo test --release -p nexus-runtime --test nns_moe

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lib3.txt`: log of the run
- `logs/moe3.txt`: log of the run
- `logs/thal.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_070721Z_runtime-nns_f78be91`
