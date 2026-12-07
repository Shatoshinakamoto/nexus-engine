# 2026-12-07_073333Z_p2pg-stage_9198954 — ADR-038 E4: nexus-p2pg vectors + nexus-runtime stage mTLS tests

- **Date (UTC) / duration:** 2026-12-07T07:33:33Z / 22.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 919895429d6d0d65b637b2f9c09d5639d0f7d919 / claude/project-thread-hkmdqq
- **Area / components under test:** p2pg-stage (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-p2pg wire/plan/seal/ledger/SPIFFE tests against the shared P2P-AI Go/C++ vectors, and loopback mutual-TLS stage sessions (happy path, replay after restart, wrong peer, foreign CA, expired plan, wrong layers, forged Open, CLI parsing)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 22.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `919895429d6d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_073333Z_p2pg-stage_9198954`
