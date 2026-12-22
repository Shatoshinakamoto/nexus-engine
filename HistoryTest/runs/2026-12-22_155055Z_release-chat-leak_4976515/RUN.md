# 2026-12-22_155055Z_release-chat-leak_4976515 — release-chat-leak

- **Date (UTC) / duration:** 2026-12-22T15:50:55Z / not recorded
- **Requested by / task or thread:** wider privacy check of the HTTP clients
- **Commit / branch / PR:** 4976515f5e21c93cfcf75d4e436949a2249dd131 / not recorded
- **Area / components under test:** release-chat-leak (manual test)
- **Machine:** cloud container

## What was tested and why

Does the published release v0.1.0-alpha.4 keep a chat for the local model on this computer? Its Linux nexus-proxy was started in front of a stand-in for Ollama, once with HTTP_PROXY set and once with a model server that answers 307.

## How it was run

The three release archives were downloaded and hashed. The unchanged Linux program ran with listeners on 127.0.0.1 and 127.0.0.2 that record what they get. Nothing left the machine. The macOS and Windows programs were not run.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Published program: with HTTP_PROXY set, the stand-in proxy got the whole chat text and the local model got nothing; with a 307 answer, the text was sent on to the target. None of the five programs in any of the three archives contains the front-matter code. Fixed build with the same script: nothing left in either case (fixed.log).

passed 0, failed 2, skipped 0.

## Failures and analysis

Product fault in the release: the general HTTP client was used for the local upstream.

## Verdict: fail

The chat text left the local connection in both cases.

## How to reproduce

Download the release archive, then run artifacts/leak_proxy.py with the program's path and proxy or redirect.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/leak_proxy.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/alpha4.log`: log of the run
- `logs/fixed.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_155055Z_release-chat-leak_4976515`
