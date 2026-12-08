# 2026-12-08_110000Z_nxm-v21-reader_fa2ceb9 — .nxm v2 reader: v2.1 composites with absent legacy segments open again (PC-pass report)

- **Date (UTC) / duration:** 2026-12-08T11:00:00Z / not recorded
- **Requested by / task or thread:** universal .nxm + NXLLM roadmap thread
- **Commit / branch / PR:** fa2ceb92629e3fa260e7e46c472dd4d3ca128567 / not recorded
- **Area / components under test:** nxm-v21-reader (integration test)
- **Machine:** cloud container

## What was tested and why

PC pass found the 671B linked composite (~12 KB) failing nexus-ollama inspect with 'Invalid or unaligned .nxm v2 segment #1 bounds'. Reproduced in the cloud with a 12 KB linked composite made by composite-create: the v2.1 writer leaves legacy segments 1-7 as (0,0) and both v2 readers (UniversalContainer::open, NxmV2Container::from_page_aligned_bytes) refused offset 0. Fix: (0,0) means absent; all other bad extents still refused.

## How it was run

nexus-ollama composite-create with one linked-file component, then inspect before/after; cargo test -p nexus-ollama --no-fail-fast --lib plus the 7 container test files; the new test run without the fix to prove it catches the bug.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

After the fix inspect reports nxm-v2.1 with its component. New test nxm_v21_universal_open 2/2 (fails without the fix, 1/2). lib 160/160, cmp_batch 17/17, compile 3/3, composite_v21 2/2, con02_con03 2/2, universal 4/4. golden_container_corpus fails 0/1 with and without the fix (pre-existing, unrelated).

passed 190, failed 1, skipped 0.

## Failures and analysis

golden_container_corpus_matches_byte_for_byte: pre-existing, fails identically on the unfixed tree (golden-without-fix.log).

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test -p nexus-ollama --test nxm_v21_universal_open

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cargo-tests.log`: log of the run
- `logs/golden-without-fix.log`: log of the run
- `logs/regression-test-without-fix.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/inspect-after.json`: result file
- `results/repro-before.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_110000Z_nxm-v21-reader_fa2ceb9`
