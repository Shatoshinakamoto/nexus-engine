# 2026-12-09_062338Z_embodb_6a6c03d — EMB-16 scanner fixes + Windows key ACL + lab port probe (cloud)

- **Date (UTC) / duration:** 2026-12-09T06:23:38Z / 163.5 s
- **Requested by / task or thread:** Design embodied-AI database architectures
- **Commit / branch / PR:** 6a6c03dfb32cdfaa44c9939c6834b38b608b805d (plus uncommitted changes) / not recorded
- **Area / components under test:** embodb (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-embodb tests after the EMB-16 JS scanner fixes (new js_study_fixes test), the pack key folder creation test, and both swarm labs (embodb, sitelearn) with the new free-port probe. The Windows-only ACL code is type-checked for x86_64-pc-windows-msvc separately and runs on the PC. Includes the EMB-16 study report (artifacts/emb16-report.json).

## How it was run

/tmp/emb16/run.sh: cargo test -p nexus-embodb; cargo test -p nexus-runtime --test embodb_swarm_lab --test sitelearn_swarm_lab. Study: scripts/research/emb16_treesitter_study.py vs tree-sitter 0.25.2 on 3,594 files.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 54, failed 0, skipped 0 (tests); exit code 0; duration 163.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash run.sh (see command.txt); study command in docs/research/emb16-treesitter-study.md

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/emb16-report.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_062338Z_embodb_6a6c03d`
