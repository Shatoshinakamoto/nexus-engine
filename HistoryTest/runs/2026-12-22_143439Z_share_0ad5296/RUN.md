# 2026-12-22_143439Z_share_0ad5296 — Community hub and peer swarm on a real runtime: key folders, swarm folders and hub key status

- **Date (UTC) / duration:** 2026-12-22T14:34:39Z / 7.5 s
- **Requested by / task or thread:** Thread: Plan decentralized community sharing hub
- **Commit / branch / PR:** 0ad5296b8ceb1a6e09df7bbfc16523979b36e96c / main
- **Area / components under test:** share (e2e test)
- **Machine:** cloud container

## What was tested and why

A real nexus-runtime process, started the way NEXUS Desktop starts it, must keep a copy with its own data folder apart from the usual one: its own signing keys (CSH-PC-3b), its own swarm settings, node key, consent and community packages (SWM-20), and must leave the usual folders untouched. It also checks that the hub status names the access key really in use, that a CRLF skill packs and that new folders and key files are readable by the owner only.

## How it was run

One script (artifacts/keys-gate.sh) builds both programs from this commit and runs scripts/real/csh_keys_check.sh with them on 127.0.0.1:18438 in a private temporary folder. The swarm network is kept off.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 59, failed 0, skipped 0 (packages); exit code 0; duration 7.5 s.

## Failures and analysis

None.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash keys-gate.sh from the repository root (the script is in artifacts/).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/keys-gate.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_143439Z_share_0ad5296`
