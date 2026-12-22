# 2026-12-22_113722Z_embodb-enw29_ec0ad64 — ENW-29 intent tag per skill in nexus-embodb

- **Date (UTC) / duration:** 2026-12-22T11:37:22Z / 62.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ec0ad64089c064fe80c469b4143daa71f91e249e (plus uncommitted changes) / not recorded
- **Area / components under test:** embodb-enw29 (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-embodb skills/pack tests incl. enw29_intent_tagged_pack_from_nxdb (shared nexus-database vector: tagged + untagged skill pack, byte-identical re-export, tampered tag, off-menu word)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 82, failed 0, skipped 0 (tests); exit code 0; duration 62.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ec0ad64089c0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_113722Z_embodb-enw29_ec0ad64`
