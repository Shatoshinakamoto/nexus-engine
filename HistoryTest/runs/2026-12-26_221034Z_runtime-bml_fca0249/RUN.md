# 2026-12-26_221034Z_runtime-bml_fca0249 — BML-7: a long history stays in the prefix cache of the server

- **Date (UTC) / duration:** 2026-12-26T22:10:34Z / not recorded
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** fca024980f52a975be475f22fa9d870b785c7fca / bml7-local (not pushed yet)
- **Area / components under test:** runtime-bml (bench test)
- **Machine:** cloud container

## What was tested and why

Whether a second turn of a long conversation reuses the first one once the server sizes its prefix cache from the memory.

## How it was run

Release server, Qwen3-0.6B Q8_0 compiled to .nexus, 15.7 GiB machine with 4 processor threads. run.sh starts a server and sends two raw generate requests (turns.py): 4,382 tokens, then the same history plus one line. Old server (PR 614 build) and new server in the order old, new, old, new. Then the runtime tests that touch the prefix cache, the library tests and clippy.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Old server: turn 1 58.5 and 89.2 s, turn 2 58.1 and 106.4 s, nothing kept (entries 0). New server: turn 1 76.6 and 71.8 s, turn 2 1.7 and 1.4 s, 4,368 tokens reused, limit 1.67 GiB. Old and new answers of a turn are the same. Affected runtime test files: 79 passed, 2 failed, 3 ignored on the first run; both failures were in runtime_integration (status 422 with less than 16 GiB of disk free) and that file passed 67 of 67 after build cache was freed. Library tests: 1,818 passed, 0 failed, 10 ignored. Clippy with warnings as errors passed (its log was not kept).

passed 1899, failed 0, skipped 13.

## Failures and analysis

Two tests of runtime_integration failed once for low disk space, see results.

## Verdict: pass

No reason recorded.

## How to reproduce

bash run.sh <nexus-runtime> <port> 200, with a compiled Qwen3-0.6B Q8_0 in the models folder; cargo test -p nexus-runtime --locked

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec/affected-first-run.txt`: log of the run
- `logs/rec/after-1.log`: log of the run
- `logs/rec/after-2.log`: log of the run
- `logs/rec/before-1.log`: log of the run
- `logs/rec/before-2.log`: log of the run
- `logs/rec/lib-result.txt`: log of the run
- `logs/rec/run.sh`: log of the run
- `logs/rec/runtime_integration-rerun.log`: log of the run
- `logs/rec/turns.py`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_221034Z_runtime-bml_fca0249`
