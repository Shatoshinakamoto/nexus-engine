# 2026-12-12_202921Z_nexus-pack_c8b35af — NTI-73 unit and HTTP tests: pack exact counts + /v1/nexus/tokens/count

- **Date (UTC) / duration:** 2026-12-12T20:29:21Z / 357.1 s
- **Requested by / task or thread:** NTI-73 exact token counts
- **Commit / branch / PR:** c8b35af509cf952155bc835cdd8eb9ea7865f569 / not recorded
- **Area / components under test:** nexus-pack (unit test)
- **Machine:** cloud container

## What was tested and why

NTI-73: nexus pack --tokenizer replaces the 4-characters estimate with the runtime's own token counts. Checks the pack unit tests (exact counts drive the budget, batching in newline pieces, endpoint and model-name checks, failing or lying counter fails the pack) and the runtime route over real HTTP on a synthetic model (count with add_special equals /v1/completions usage.prompt_tokens; hostile requests refused).

## How it was run

cargo test (debug, -j 2) of claude-rust-core pack:: tests, nexus-runtime lib tests token_count + api_surface, and nexus-runtime --test nti73_token_count; commands chained with an rc flag so one failure does not hide the rest.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 34, failed 0, skipped 0 (tests); exit code 0; duration 357.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 bash -c 'rc=0; (cd claude-rust && cargo test -q -j 2 -p claude-rust-core --lib -- pack::) || rc=1; cargo test -q -j 2 -p nexus-runtime --lib -- token_count api_surface || rc=1; cargo test -q -j 2 -p nexus-runtime --test nti73_token_count || rc=1; exit $rc'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_202921Z_nexus-pack_c8b35af`
