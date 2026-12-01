# 2026-12-01_150652Z_runtime-cube_0c08649 — RCR-6 undo of an injection: serial, batched, HTTP and real Qwen 2.5 0.5B

- **Date (UTC) / duration:** 2026-12-01T15:06:52Z / not recorded
- **Requested by / task or thread:** RCR-6 undo follow-up
- **Commit / branch / PR:** 0c086492 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Checks that an injection can be taken back while a generation runs (serial path, batching scheduler, POST /v1/nexus/sessions/{id}/undo) and that the request then continues exactly as if the injection had never been sent.

## How it was run

NEXUS_REAL_UNDO_MODEL=<qwen2.5-0.5b-q8.nexus> cargo test --release -p nexus-runtime --test cube_undo -- --include-ignored --nocapture. Synthetic dense, Mamba and hybrid models; real Qwen 2.5 0.5B q8 over HTTP (inject after 4 s, undo 1.2 s later).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

6 passed, 0 failed. Serial (dense, Mamba, hybrid) and batched (with 3 sibling requests): final output and the client's view after dropping rolled-back tokens equal the plain run. Real Qwen over HTTP: undo scheduled, rolled back to 38 tokens, rollback announced in the stream, client text equals the plain answer. In the real run no text had been released by the stream gate yet at the rollback point (keep_chars 0); the cut of already-released text is covered by the StreamGate::rewind unit test and the serial client-view checks. The synthetic HTTP test finishes too fast to exercise a rollback; it covers the undo URL, 404 for unknown and ended ids.

passed 6, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `0c086492` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/undo_real.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_150652Z_runtime-cube_0c08649`
