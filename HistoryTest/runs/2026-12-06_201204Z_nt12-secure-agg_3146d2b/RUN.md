# 2026-12-06_201204Z_nt12-secure-agg_3146d2b — NT-12 research: secure aggregation (pairwise masking) cost and robustness cost

- **Date (UTC) / duration:** 2026-12-06T20:12:04Z / 9.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3146d2b21e7b38449020f6596e5e9ef4cae7e840 / main
- **Area / components under test:** nt12-secure-agg (eval test)
- **Machine:** cloud container

## What was tested and why

examples/nt12_secure_agg_lab.rs: Bonawitz-style pairwise masks (X25519+HKDF+ChaCha20, u32 fixed point) exactness and cost at 1M, 6.9M and 63.2M params with 10 clients; shipped aggregate() vs plain mean under poisoning

## How it was run

cargo run --release -p nexus-runtime --example nt12_secure_agg_lab -- 10

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 9.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3146d2b21e7b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_201204Z_nt12-secure-agg_3146d2b`
