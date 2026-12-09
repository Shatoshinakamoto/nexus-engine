# 2026-12-09_063340Z_embodb_7ce0c49 — Embodied databases on Windows PC, rerun after key ACL + lab port fixes

- **Date (UTC) / duration:** 2026-12-09T06:33:40Z / not recorded
- **Requested by / task or thread:** Design embodied-AI database architectures
- **Commit / branch / PR:** 7ce0c497059f4437ce1830c04800216be8945000 / not recorded
- **Area / components under test:** embodb (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Re-run on Windows of the fixes from 6a6c03df: owner-only ACL on the pack signing key (new and pre-existing keys), key-folder creation, and the swarm labs' free-port probe.

## How it was run

Remote Control session on the owner's PC, detached worktree on A: at 7ce0c497, CPU only at below-normal priority, rustc 1.99.1. cargo test -p nexus-embodb; cargo test -p nexus-runtime --test embodb_swarm_lab --test sitelearn_swarm_lab (5 times); cargo test -p nexus-runtime --test embodb_http; pack-key into a new folder and into the old folder, icacls on both keys.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-embodb 51/51 (pack test's Windows icacls check ran and passed). Swarm labs 10/10 over five runs, no socket errors. embodb_http 2/2. New key folder created; new key icacls: only <host>\<user>:(F). Old key from run 1 had Administrators/SYSTEM/Authenticated Users(M)/Users(RX), all inherited; after pack-key (same public key kept) it shows only <host>\<user>:(F), no inherited entries.

passed 63, failed 0, skipped not counted.

## Failures and analysis

None. Review finding (not a failure): the key folder itself kept its inherited ACL, so on a shared drive another account could swap the folder; fixed after this run (folder locked on creation, foreign-owned keys refused). One unrelated Windows-only build warning (unused max in nexus-p2pg files.rs) silenced in the same follow-up.

## Verdict: pass

all tests pass; both run-1 bugs confirmed fixed on Windows

## How to reproduce

Check out commit `7ce0c497059f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_063340Z_embodb_7ce0c49`
