# 2026-12-12_142515Z_nexus-pack_8dc80f2 — NTI-5 gate: nexus pack vs Repomix 1.19.0 on planted fake secrets and on the whole nexus-engine tree

- **Date (UTC) / duration:** 2026-12-12T14:25:15Z / 33.0 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS
- **Commit / branch / PR:** 8dc80f2c027c3864ee54eb117cf68b17d81c6ce6 / not recorded
- **Area / components under test:** nexus-pack (eval test)
- **Machine:** cloud container

## What was tested and why

Plan gate for NTI-5: a pack of nexus-engine is byte-identical over two runs and none of 11 planted fake secrets reaches the pack. Repomix 1.19.0 (MIT, study tool, npm folder outside the product, --ignore-scripts) is run the same way for comparison. Also measures time, files, output size and the chars/4 token estimate against Repomix's tokenizer count.

## How it was run

scripts/research/nti5_pack_compare.py NEXUS_BIN . OUT_DIR REPOMIX_BIN: builds a fixture folder with 11 fake secrets assembled at run time, packs it twice with each tool, then packs the whole repository twice with each tool; only digests, sizes and counts are kept (no pack text). nexus = claude-rust/target/release/nexus built from this commit.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 33.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo build -p claude-rust-core --bin nexus --release && cd .. && mkdir /tmp/rmx && (cd /tmp/rmx && npm init -y && npm install --ignore-scripts repomix@1.19.0) && python3 -I scripts/research/nti5_pack_compare.py claude-rust/target/release/nexus . /tmp/out /tmp/rmx/node_modules/.bin/repomix

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/cmp-root/compare.json`: other evidence
- `artifacts/cmp-root/compare.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_142515Z_nexus-pack_8dc80f2`
