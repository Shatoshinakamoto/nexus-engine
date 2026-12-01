# 2026-12-01_062424Z_runtime-nns_57c1a4d — Synthetic tests: MoE gating, .nxn auto-loading, nxn unit tests, recovery tests

- **Date (UTC) / duration:** 2026-12-01T06:24:24Z / 3.2 s
- **Requested by / task or thread:** NNS-2, NNS-6 auto-load, NNS-1e
- **Commit / branch / PR:** 57c1a4debeaac93701dacfa1c5f458dc27130467 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-nns (unit test)
- **Machine:** cloud container

## What was tested and why

NNS-2 synthetic MoE gating (separate and packed experts), .nxn sidecar auto-loading (trusted, tampered, untrusted signer), nxn unit tests (auto-load setting, trust list, capped read), NNS-1d/1e synthetic recovery tests.

## How it was run

cargo test --release -p nexus-runtime --test nns_moe --test nns_nxn --test nns_recover; cargo test --release -p nexus-runtime --lib nxn::

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 0 (tests); exit code 0; duration 3.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `57c1a4debeaa` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_062424Z_runtime-nns_57c1a4d`
