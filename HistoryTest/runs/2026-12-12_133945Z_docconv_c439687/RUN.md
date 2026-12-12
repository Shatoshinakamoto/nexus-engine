# 2026-12-12_133945Z_docconv_c439687 — NTI-45 isolated document converter: full suite with NTI45_FUZZ_ITERS=400 (4,400 mutated documents)

- **Date (UTC) / duration:** 2026-12-12T13:39:45Z / 57.8 s
- **Requested by / task or thread:** NTI-45 (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** c4396878da8684c12198bce4a45dbcb458f5e1c4 / not recorded
- **Area / components under test:** docconv (integration test)
- **Machine:** cloud container

## What was tested and why

Same suite as 2026-12-12_133916Z_docconv_c439687, with the fuzz variable actually set in the process environment: recall/tables, imprisonment, fixed argv, hostile files, 4,400 seeded mutations, CLI, route.

## How it was run

NTI45_FUZZ_ITERS=400 exported in the shell that started the recorder; cargo test -p nexus-runtime --features docconv --test nti45_docconv -- --nocapture --test-threads=4 (Linux x86_64 cloud, debug build).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 57.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_133945Z_docconv_c439687`
