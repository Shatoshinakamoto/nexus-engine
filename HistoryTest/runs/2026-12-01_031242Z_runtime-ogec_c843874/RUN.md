# 2026-12-01_031242Z_runtime-ogec_c843874 — MusicGen generate() output unchanged by the streaming refactor (byte-identical WAV)

- **Date (UTC) / duration:** 2026-12-01T03:12:42Z / not recorded
- **Requested by / task or thread:** OGEC-4
- **Commit / branch / PR:** c8438748955aae5abad8cfac617f83f8a1349720 / not recorded
- **Area / components under test:** runtime-ogec (integration test)
- **Machine:** cloud container

## What was tested and why

OGEC-4 rewrote MusicGen::generate as a one-chunk call of the new generate_streaming. This checks the output is bit-for-bit the same as before the change.

## How it was run

Ignored live test live_generation_makes_sound (prompt 'calm piano melody', 2 s, seed 7, temperature 1.0, top-k 250) with NEXUS_MUSICGEN_DIR=real musicgen-small and NEXUS_MUSICGEN_OUT, run on origin/main 44dc5ab (a detached worktree) and on the OGEC-4 commit, then cmp of the two WAV files.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Both runs: 64000 samples, rms 4203.15; cmp reports the WAV files identical. Test passed on both.

passed 2, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

NEXUS_MUSICGEN_DIR=<dir> NEXUS_MUSICGEN_OUT=<out.wav> cargo test --release -p nexus-runtime --lib live_generation_makes_sound -- --ignored --nocapture (on both commits), then cmp

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_031242Z_runtime-ogec_c843874`
