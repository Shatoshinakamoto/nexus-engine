# 2026-12-01_145726Z_proxy-mpi-stream-real_353a60d — Real proxy + native runtime: an injected reply runs past the 30 s upstream timeout

- **Date (UTC) / duration:** 2026-12-01T14:57:26Z / not recorded
- **Requested by / task or thread:** mid-prompt injection thread
- **Commit / branch / PR:** 353a60d245af8ad1e51ec12646f39bc44faf7b02 / not recorded
- **Area / components under test:** proxy-mpi-stream-real (integration test)
- **Machine:** cloud container

## What was tested and why

End-to-end check of the proxy fix: release nexus-proxy with NEXUS_UPSTREAM_TIMEOUT_SECS unset (30 s) in front of the release native runtime with Qwen 2.5 0.5B Q8_0; a streamed injectable chat; the message is added through the proxy after 35 s.

## How it was run

nexus-runtime serve --models-dir <qwen folder> --port 11610; nexus-proxy --port 11610+1 --runtime-url http://127.0.0.1:11610; runtime default_max_tokens 4000; node e2e-script.mjs

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Stream ran 39.9 s with no error line; inject at 38.9 s returned 202 native; the reply ends with BANANA; nexus_injections_applied [480].

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `353a60d245af` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/e2e-script.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/e2e.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_145726Z_proxy-mpi-stream-real_353a60d`
