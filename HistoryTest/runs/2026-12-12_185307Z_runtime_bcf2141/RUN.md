# 2026-12-12_185307Z_runtime_bcf2141 — NXDB-32 prefix KV on disk: unit + integration tests

- **Date (UTC) / duration:** 2026-12-12T18:53:07Z / 505.3 s
- **Requested by / task or thread:** Design the new database LLM architecture (NXDB-32)
- **Commit / branch / PR:** bcf2141435515916bcfc997dcc9e20691c83b099 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

prefix_disk.rs unit tests (round trip, caps/eviction/budget, owner-only folder + symlink refusal) and tests/nxdb32_prefix_disk.rs (restart equals cold run token for token; other model (Q4_0 vs Q8_0) and one-byte-damaged file refused and deleted; model rewrite moves the key; prefix cache off ignores the folder)

## How it was run

Release build at the commit under test; synthetic transformer compiled to .nexus in scratch folders; no network, no real weights.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 505.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bcf214143551` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_185307Z_runtime_bcf2141`
