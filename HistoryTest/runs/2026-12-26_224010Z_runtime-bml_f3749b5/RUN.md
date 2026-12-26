# 2026-12-26_224010Z_runtime-bml_f3749b5 — BML-2: how much of the IQ3_S kernel is unpacking the block

- **Date (UTC) / duration:** 2026-12-26T22:40:10Z / not recorded
- **Requested by / task or thread:** thread: Learn big-model speed tricks from TPU video
- **Commit / branch / PR:** f3749b51a34db024d342170b11b5af95c231666b / bml7-local (not pushed yet)
- **Area / components under test:** runtime-bml (bench test)
- **Machine:** cloud container

## What was tested and why

Whether a repacked block layout (BML-2) could make the in-place IQ3 kernel much faster.

## How it was run

A throwaway program (kept in the logs) times, on 40,000 random IQ3_S blocks on one thread, the unpacking of each block alone (nexus_ollama iq_groups) and the unpacking with the AVX2 multiply of the runtime's kernel.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

round 0: unpack 1.7 ms, unpack+multiply 3.0 ms, unpack share 56 %, 1.48 GB/s;round 1: unpack 1.3 ms, unpack+multiply 2.6 ms, unpack share 51 %, 1.66 GB/s;round 2: unpack 1.3 ms, unpack+multiply 2.6 ms, unpack share 50 %, 1.70 GB/s;round 3: unpack 1.3 ms, unpack+multiply 2.6 ms, unpack share 49 %, 1.69 GB/s;round 4: unpack 1.2 ms, unpack+multiply 2.6 ms, unpack share 47 %, 1.67 GB/s; Unpacking is about half of the time (47 to 61 percent over the runs). IQ3_S indices are already whole bytes, so a layout with aligned fields has nothing to align; the cost is the table lookups.

passed 1, failed 0, skipped 0.

## Failures and analysis

None.

## Verdict: pass

No reason recorded.

## How to reproduce

Copy the two files of the logs into an empty folder (main.rs under src), point the path at the checkout, cargo run --release.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec4/Cargo.toml.txt`: log of the run
- `logs/rec4/iqsplit_main.rs.txt`: log of the run
- `logs/rec4/run.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_224010Z_runtime-bml_f3749b5`
