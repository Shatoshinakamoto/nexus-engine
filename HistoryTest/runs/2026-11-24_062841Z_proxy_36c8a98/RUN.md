# 2026-11-24_062841Z_proxy_36c8a98 — Release build of nexus-proxy and nexus-runtime after url 2.5.9 (RUSTSEC-2026-0592)

- **Date (UTC) / duration:** 2026-11-24T06:28:41Z / 0.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 5, packaging and release
- **Commit / branch / PR:** 36c8a98221f2e034ff618922a14139100e183adc / claude/project-thread-4nhwej
- **Area / components under test:** proxy (build test)
- **Machine:** cloud container

## What was tested and why

The two service programs that both installers bundle, built from the locked root workspace after cargo update -p url@2.5.8 --precise 2.5.9 (form_urlencoded 1.2.3 with it).

## How it was run

cargo build --release --locked -p nexus-proxy -p nexus-runtime in the repository root.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build --release --locked -p nexus-proxy -p nexus-runtime

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_062841Z_proxy_36c8a98`
