# 2026-12-07_083000Z_drive-safeguards_62eb706 — PC-DRV-10: integrity-check twice on the 671B shards

- **Date (UTC) / duration:** 2026-12-07T08:30:00Z / not recorded
- **Requested by / task or thread:** Archive benchmarks and protect drives
- **Commit / branch / PR:** 62eb706e / not recorded
- **Area / components under test:** drive-safeguards (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

DRV-10 ledger baseline then a full re-read (--max-age-days 0) of 9 DeepSeek-V3-0324 Q4_K_M shards on A:

## How it was run

nexus-ollama integrity-check --ledger A:\nexus-tests\drv-pass\integrity-ledger.json <9 shards>, twice; shard 8 then hashed 3x with Python

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Run 1: baseline for 9 shards in 923 s. Run 2: 507 s, exit 1, 8 unchanged, shard 8 changed (baseline cde24cd28c4f69eb.., re-read 51b3110b03bc05af..). Python hashed shard 8 three times: 51b3110b.. each time; file last written 29 Nov. So run 1's single sequential read of shard 8 was wrong, not the file.

passed 8, failed 1, skipped not counted.

## Failures and analysis

One wrong read with a single sequential reader (backs the RAM lead). Tool defect: a one-read baseline was saved and would flag the healthy file forever; fixed in the cloud the same day (baseline now confirmed by a second read).

## Verdict: fail

owner-requested full PC pass (drive checks)

## How to reproduce

Check out commit `62eb706e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_083000Z_drive-safeguards_62eb706`
