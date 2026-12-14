# 2026-12-12_182835Z_lmstudio-api_d18d327 — NTI-79 WebSocket end-to-end tests + NTI-14 REST rerun + runtime_integration regression (synthetic model, loopback)

- **Date (UTC) / duration:** 2026-12-12T18:28:35Z / 212.4 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS (NTI-79)
- **Commit / branch / PR:** d18d327e7032420b51dc1bd70099d25616ddb489 / not recorded
- **Area / components under test:** lmstudio-api (e2e test)
- **Machine:** cloud container

## What was tested and why

tests/nti79_lmstudio_ws.rs (6): off by default (404 with and without upgrade), cross-origin and wrong-passkey refusals, non-auth first frame, unknown frame types, system namespace shapes, getOrLoad/predict/tokenize/countTokens/applyPromptTemplate/getLoadConfig/empty-query/unload flow, loadModel, cancel -> userStopped, predict refusals, Host check without a token. tests/nti14_lmstudio_api.rs (4) rerun because the REST chat stream now shares lmstudio_api::openai_stream. tests/runtime_integration.rs as a regression for the api_surface table rows and router.

## How it was run

A synthetic dense model compiled into a scratch folder, servers on 127.0.0.1 with OS-assigned ports, tokio-tungstenite =0.24.0 client. Cloud container, 4 CPUs, debug profile with CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 exported, nice -j 2.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 75, failed 0, skipped 3 (tests); exit code 0; duration 212.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test nti79_lmstudio_ws --test nti14_lmstudio_api --test runtime_integration

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_182835Z_lmstudio-api_d18d327`
