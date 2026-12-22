# 2026-12-22_063423Z_share_2dfc0ee — CSH-24 embodied-pack and nxdb-pack kinds: unit (real vectors), clippy, fmt, lock, CLI flow

- **Date (UTC) / duration:** 2026-12-22T06:34:23Z / 32.7 s
- **Requested by / task or thread:** Plan decentralized community sharing hub (CSH-24)
- **Commit / branch / PR:** 2dfc0ee00564cf06bf963c21fd2a8bcac3183b1a / not recorded
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

packs.rs: embodied-pack via nexus-embodb verifier, nxdb-pack via nxdb body_pack::verify, pack compat block; tamper refused; CLI pack/verify/install for both kinds; non-pack file refused.

## How it was run

bash /tmp/csh24-run.sh from the repo root (script text in a note).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 65, failed 0, skipped 0 (tests); exit code 0; duration 32.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the script from the repo root on this commit with ../nexus-database checked out.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_063423Z_share_2dfc0ee`
