# 2026-12-13_023225Z_router9-gemini_277c4ab — NTI-99 Gemini API surface: router9 unit and HTTP tests

- **Date (UTC) / duration:** 2026-12-13T02:32:25Z / 4.1 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations)
- **Commit / branch / PR:** 277c4ab05cf44622da075d017f5b2ec23cccae6b / not recorded
- **Area / components under test:** router9-gemini (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-router9 whole suite after adding gemini.rs and the /v1beta/models route: 10 gemini unit tests (path parsing, Gemini CLI round-trip translation, id matching, tool modes, caps, SSE frames read like the SDK, frame injection, mid-stream error, collected answer) plus 5 HTTP tests in tests/nti99_gemini.rs against a scripted OpenAI upstream (streaming tool round trip, non-streaming + countTokens, router key in x-goog-api-key and ?key= refused, bad paths/bodies, upstream failure fails closed), plus the existing router9 tests

## How it was run

cargo test -p nexus-router9 -j 2 (debug info off, no incremental)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 55, failed 0, skipped 0 (tests); exit code 0; duration 4.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-router9

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_023225Z_router9-gemini_277c4ab`
