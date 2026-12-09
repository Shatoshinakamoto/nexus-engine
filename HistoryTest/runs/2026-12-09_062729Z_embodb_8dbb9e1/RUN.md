# 2026-12-09_062729Z_embodb_8dbb9e1 — Embodied databases on Windows PC (EMB-14/15 + code bench), first pass

- **Date (UTC) / duration:** 2026-12-09T06:27:29Z / not recorded
- **Requested by / task or thread:** Design embodied-AI database architectures
- **Commit / branch / PR:** 8dbb9e1064b6a39fbcb2acf9d534728259900a80 / not recorded
- **Area / components under test:** embodb (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

First Windows run of nexus-embodb (packs, skills, atlas, code graph), the swarm share.skills topic, the runtime embodb routes and the two-node embodb swarm lab, plus the code-graph bench on the PC's own checkout and a pack-key check. CPU only, detached worktree, build output on the A: drive.

## How it was run

Remote Control session on the owner's PC: detached git worktree at 8dbb9e10 on A:, CARGO_TARGET_DIR on A:, rustc 1.99.1. cargo test -p nexus-embodb; cargo test -p nexus-swarm; cargo test -p nexus-runtime --test embodb_http --test embodb_swarm_lab (lab repeated); nexus-embodb code-bench; nexus-embodb pack-key --key-dir <new folder>; icacls on the key.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-embodb 50/50 pass; nexus-swarm 115/115 pass; embodb_http 2/2 pass. embodb_swarm_lab failed about 1 run in 6 with a socket bind error; three reruns on other ports passed. code-bench: 960 files, 28,310 symbols, median read 108.7x smaller than the whole file, 73.2x in total; refs hit the 200,000 cap. pack-key into a folder that did not exist failed with io. icacls showed the new signing key inherited the folder ACL (Authenticated Users: Modify, Users: Read).

passed 167, failed 1, skipped not counted.

## Failures and analysis

1) Lab flake = test setup: Windows (Hyper-V/WinNAT) reserves UDP ranges 51465-52164, 58123-58322, 58424-58925 on this PC; the lab's fixed formula 51000+2*(pid%4000)+1 can land inside. Fixed in 6a6c03df (free-port probe). 2) pack-key into a missing folder = product bug, fixed in 6a6c03df. 3) CWE-732 product bug: key file mode 0600 only applied on Unix; Windows inherited the folder ACL. Fixed in 6a6c03df (owner-only DACL, inheritance off, re-applied on load).

## Verdict: partial

unit suites pass, but one lab flaked and two product bugs (key ACL, missing folder) were found

## How to reproduce

Check out commit `8dbb9e1064b6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_062729Z_embodb_8dbb9e1`
