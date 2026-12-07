# 2026-12-07_070415Z_runtime-nns_7f8dd79 — nns_nxn tests incl. .nxn fuzz corpus replay + 20,000 mutations

- **Date (UTC) / duration:** 2026-12-07T07:04:15Z / not recorded
- **Requested by / task or thread:** NNS-6 fuzz
- **Commit / branch / PR:** 7f8dd79b7fc9ab4221a296233a35e4ce3ef0a118 / main
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

New fuzz_nxn corpus and stable replay: every .nxn reader call returns without panic, including after a valid signature.

## How it was run

cargo test --release -p nexus-runtime --test nns_nxn; cargo check of fuzz/ fuzz_nxn on stable (cargo-fuzz needs nightly, not available).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

4 passed (replay test 3.3 s); fuzz target type-checks.

passed 4, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `7f8dd79b7fc9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nxn-fuzz.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_070415Z_runtime-nns_7f8dd79`
