# 2026-12-11_080628Z_runtime_a77377c — MDC-9 advisory execution wiring: full lib suite re-run after commit

- **Date (UTC) / duration:** 2026-12-11T08:06:28Z / not recorded
- **Requested by / task or thread:** owner: MDC-9 execution wiring
- **Commit / branch / PR:** a77377c8c8a51ad194f3c026ef5cde9a8e984bb3 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** CI runner

## What was tested and why

Re-ran the full nexus-runtime lib suite after the advisory execution-wiring commit to confirm no regressions: 1180 passed, 0 failed, 7 ignored. (An earlier interleaved run showed 11 server::tests failures; re-running that test alone passes and the full suite on the committed tree is green.)

## How it was run

cargo test -p nexus-runtime --lib (full, unfiltered).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1180 passed; 0 failed; 7 ignored (8.04 s). No GPU device created, no GPU work.

passed 1180, failed 0, skipped 7.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo test -p nexus-runtime --lib

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-11_080628Z_runtime_a77377c`
