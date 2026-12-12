# 2026-12-12_213232Z_nexus-cli_9d3d124 — nexus-cli suite after NTI-42 preset approval tools (1 pre-existing benchmark failure)

- **Date (UTC) / duration:** 2026-12-12T21:32:32Z / 8.3 s
- **Requested by / task or thread:** Integrate fast-anything into NEXUS
- **Commit / branch / PR:** 9d3d124931486abfd5aa5e32c4176841e6d2b71e / not recorded
- **Area / components under test:** nexus-cli (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-cli tests incl. new fast-anything preset assertions (approval tools, no approver token written).

## How it was run

npm run build in packages/mcp-gateway and packages/nexus-cli; npx tsx --test tests/nexus-cli.test.ts

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 1, skipped 0 (tests); exit code 1; duration 8.3 s.

## Failures and analysis

CLI HTTP benchmark integration 'measures local streaming requests' fails identically at the parent commit 6118af03 (checked with git stash): pre-existing, not from NTI-42.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

Check out commit `9d3d12493148` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_213232Z_nexus-cli_9d3d124`
