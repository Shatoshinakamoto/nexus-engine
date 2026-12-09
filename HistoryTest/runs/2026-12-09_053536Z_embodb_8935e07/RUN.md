# 2026-12-09_053536Z_embodb_8935e07 — nexus-embodb tests incl. signed packs (EMB-14)

- **Date (UTC) / duration:** 2026-12-09T05:35:36Z / 17.5 s
- **Requested by / task or thread:** thread Design embodied-AI database architectures
- **Commit / branch / PR:** 8935e0755b0c0dfe0d8519116e81fe0a688d5ef7 / not recorded
- **Area / components under test:** embodb (unit test)
- **Machine:** cloud container

## What was tested and why

Full nexus-embodb suite plus tests/pack.rs: machine A learns a simulated app and compiles a skill, exports a signed pack; empty machine B imports it and plans the route and runs the skill without exploring; peer counts capped at 3, local edges keep their counts, labels only on opt-in, other apps never travel; tampered head/segment/signature, untrusted or swapped key, future time, hostile segments (foreign app, bad ids, unknown action, negative counts, unknown fields) refused with nothing written; one segment verifies alone against the signed Merkle root; key and pack files 0600, links refused, oversize refused; CLI verify/import.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 51, failed 0, skipped 0 (tests); exit code 0; duration 17.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8935e0755b0c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_053536Z_embodb_8935e07`
