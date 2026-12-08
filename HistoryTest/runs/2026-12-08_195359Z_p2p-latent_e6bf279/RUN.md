# 2026-12-08_195359Z_p2p-latent_e6bf279 — C1 latent thought packets over P2PG mutual TLS

- **Date (UTC) / duration:** 2026-12-08T19:53:59Z / 246.6 s
- **Requested by / task or thread:** p2p-porting-desktop-redesign
- **Commit / branch / PR:** e6bf2797099f40b62b87c2d9f7f6b8c9d1f64a22 / not recorded
- **Area / components under test:** p2p-latent (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-p2pg latent frame/seal/decode unit tests, runtime p2pg_latent + mesh_egress unit tests, and latent packets over real mutual TLS 1.3 on loopback (order, replay, wrong key, stage frame refused); p2pg_stage tests rerun alongside

## How it was run

cargo test -p nexus-p2pg; cargo test -p nexus-runtime --lib p2pg_latent mesh_egress; cargo test -p nexus-runtime --test p2pg_stage (test PKI generated at test time)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 36, failed 0, skipped 0 (tests); exit code 0; duration 246.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e6bf2797099f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_195359Z_p2p-latent_e6bf279`
