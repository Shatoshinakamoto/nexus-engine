# 2026-12-26_232920Z_share_2e65cdb — Real hub and signed-record checks with main fa822c1b9

- **Date (UTC) / duration:** 2026-12-26T23:29:20Z / not recorded
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 2e65cdb995a334484db4b3a2a4cff1463bd5c24e (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

csh_hub_check.sh (137 checks) and csh_proof_check.sh with a real adapter.

## How it was run

Real programs on loopback.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Both pass. Two earlier tries of the hub check stopped at its 46th step with no_room, because this container had less than 10 GiB free and the runtime keeps that much free; after clearing build files it passed.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

bash scripts/real/csh_hub_check.sh ...; bash scripts/real/csh_proof_check.sh ...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/hubcli.log`: log of the run
- `logs/hubcli2.log`: log of the run
- `logs/proof.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_232920Z_share_2e65cdb`
