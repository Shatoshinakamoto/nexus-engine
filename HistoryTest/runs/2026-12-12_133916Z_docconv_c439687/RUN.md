# 2026-12-12_133916Z_docconv_c439687 — NTI-45 isolated document converter: integration tests, hostile files, 400-per-fixture mutation fuzz

- **Date (UTC) / duration:** 2026-12-12T13:39:16Z / 13.9 s
- **Requested by / task or thread:** NTI-45 (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** c4396878da8684c12198bce4a45dbcb458f5e1c4 / not recorded
- **Area / components under test:** docconv (integration test)
- **Machine:** cloud container

## What was tested and why

The nexus-docconv helper (anydoc 0.2.5) converts office/PDF/e-book fixtures in a seccomp-imprisoned child; checks recall >= 98% vs self-written ground truth, 4x3 tables, imprisonment, fixed argv, hostile files (zip bombs, deep XML, entity chain, XXE), seeded mutation fuzz (NTI45_FUZZ_ITERS=400, 4,400 files), person CLI no-overwrite, documents route end to end.

## How it was run

cargo test -p nexus-runtime --features docconv --test nti45_docconv -- --nocapture --test-threads=4 with NTI45_FUZZ_ITERS=400 (Linux x86_64 cloud container, debug build).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 13.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NTI45_FUZZ_ITERS=400 cargo test -p nexus-runtime --features docconv --test nti45_docconv -- --nocapture

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_133916Z_docconv_c439687`
