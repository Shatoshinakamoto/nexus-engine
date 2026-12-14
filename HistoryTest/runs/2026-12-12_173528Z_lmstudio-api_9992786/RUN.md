# 2026-12-12_173528Z_lmstudio-api_9992786 — NTI-14 regression: existing streamed chat suites after the nexus_usage stamp

- **Date (UTC) / duration:** 2026-12-12T17:35:28Z / 29.1 s
- **Requested by / task or thread:** NTI-14 native tools plan
- **Commit / branch / PR:** 9992786f6c9650cc58d3f14b5dfa107ba0b8743e / not recorded
- **Area / components under test:** lmstudio-api (integration test)
- **Machine:** cloud container

## What was tested and why

The last streamed /v1/chat/completions chunk now carries nexus_usage; these existing suites check streamed chat, injection, tools, follow-ups and diagnostics still behave.

## How it was run

cargo test -p nexus-runtime --test T for T in runtime_integration mpi_inject_http cube_inject diagnostics_routes mpx_follow_up mpx_tool_result ogec_text_clock_http, each target run separately (a failing target does not hide the rest).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 95, failed 0, skipped 3 (tests); exit code 0; duration 29.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

for t in runtime_integration mpi_inject_http cube_inject diagnostics_routes mpx_follow_up mpx_tool_result ogec_text_clock_http; do cargo test -p nexus-runtime --test $t; done

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_173528Z_lmstudio-api_9992786`
