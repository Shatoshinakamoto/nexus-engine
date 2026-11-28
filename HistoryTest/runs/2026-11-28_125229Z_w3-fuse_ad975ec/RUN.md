# 2026-11-28_125229Z_w3-fuse_ad975ec — RR-W3-200..207 fuse real text+embedding models into a composite

- **Date (UTC) / duration:** 2026-11-28T12:52:29Z / 6.4 s
- **Requested by / task or thread:** w3-merge-quantize-train
- **Commit / branch / PR:** ad975ec377edba11685405e4162651034313d928 / claude/project-thread-evso16
- **Area / components under test:** w3-fuse (e2e test)
- **Machine:** cloud container

## What was tested and why

Compose SmolLM2 q8_0 and MiniLM into a .nxm v2.1 composite; verify, unpack bit-exact, remove, rollback, tamper detection, anti-rollback.

## How it was run

tests/real/merge/fuse_composite.py target/release/nexus-ollama

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped not counted; exit code 0; duration 6.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ad975ec377ed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_125229Z_w3-fuse_ad975ec`
