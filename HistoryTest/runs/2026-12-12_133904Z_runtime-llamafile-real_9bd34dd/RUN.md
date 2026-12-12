# 2026-12-12_133904Z_runtime-llamafile-real_9bd34dd — PRC-12b real llamafile vs its GGUF

- **Date (UTC) / duration:** 2026-12-12T13:39:04Z / 1.1 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 9bd34ddc5a69dfe918cd5253a0d01e4012997cff / not recorded
- **Area / components under test:** runtime-llamafile-real (integration test)
- **Machine:** cloud container

## What was tested and why

real llamafile mofosyne/TinyLLama-v0-5M-F16-llamafile (Apache-2.0; llamafile sha256 c03831b026a42cc43627c6efcd5b382c60af0abcf0bc6c10666cfbf37f568b9d, gguf sha256 85075ffdac973729bcec18cd6a4550e3c672c8dedeb0f65133f3f88aa35e1f2a, both match the Hugging Face LFS digests): every tensor byte-identical and same greedy tokens; the llamafile was never executed (mode a-x)

## How it was run

NEXUS_TEST_LLAMAFILE_DIR=<folder> cargo test -p nexus-runtime --test prc12b_llamafile real_llamafile -- --nocapture

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 1.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9bd34ddc5a69` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_133904Z_runtime-llamafile-real_9bd34dd`
