# 2026-12-01_102740Z_runtime-cube_3eebedb — RCR-3 part 2: layer-range embedding blocks, full runtime suite

- **Date (UTC) / duration:** 2026-12-01T10:27:40Z / 386.2 s
- **Requested by / task or thread:** Claude
- **Commit / branch / PR:** 3eebedb9dbdd5b7158695fbc02a433256db25499 (plus uncommitted changes) / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime test suite after RCR-3 part 2 (embeddings_block_layers / finish_embeddings_block: image soft tokens through layer slices), including cube_slices embedding_blocks_slice_like_whole_blocks.

## How it was run

cargo test --release -p nexus-runtime on a 4 vCPU cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1028, failed 0, skipped 6 (tests); exit code 0; duration 386.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3eebedb9dbdd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_102740Z_runtime-cube_3eebedb`
