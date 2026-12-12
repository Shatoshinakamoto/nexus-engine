# 2026-12-12_142801Z_nexus-pack_8dc80f2 — NTI-5: nexus pack vs Repomix 1.19.0 on planted fake secrets and on crates/nexus-runtime

- **Date (UTC) / duration:** 2026-12-12T14:28:01Z / 3.8 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS
- **Commit / branch / PR:** 8dc80f2c027c3864ee54eb117cf68b17d81c6ce6 / not recorded
- **Area / components under test:** nexus-pack (eval test)
- **Machine:** cloud container

## What was tested and why

Same gate as the whole-tree run, on one crate (crates/nexus-runtime) where both tools pack the same set of files, so time, size and the token estimate compare like for like. The nexus binary is rebuilt from this commit; its fixture pack SHA-256 must equal the whole-tree run's (same code, same fixture).

## How it was run

scripts/research/nti5_pack_compare.py NEXUS_BIN crates/nexus-runtime OUT_DIR REPOMIX_BIN (Repomix 1.19.0 from a throwaway npm folder, --ignore-scripts). Only digests, sizes and counts are kept.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 3.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/research/nti5_pack_compare.py claude-rust/target/release/nexus crates/nexus-runtime /tmp/out /tmp/rmx/node_modules/.bin/repomix

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/cmp-rt/compare.json`: other evidence
- `artifacts/cmp-rt/compare.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_142801Z_nexus-pack_8dc80f2`
