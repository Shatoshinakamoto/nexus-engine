# 2026-12-05_200506Z_runtime-mpx-tool_578b325 — MPX-8 fixtures plus runtime library and mid-prompt regression

- **Date (UTC) / duration:** 2026-12-05T20:05:06Z / 26.9 s
- **Requested by / task or thread:** Mid-prompt extensions thread, MPX-8
- **Commit / branch / PR:** 578b3259aa011acfea372209029ac00bf58fe88e / not recorded
- **Area / components under test:** runtime-mpx-tool (unit test)
- **Machine:** cloud container

## What was tested and why

Library unit tests (new tokenizer test tool_result_injection_is_the_templates_own_tool_turn and all ChatML/template renderers after the tool-role change), tests/mpi_inject_http.rs (tool_result accepted, picture with a tool result refused), tests/mpx_follow_up.rs, tests/mpx_think.rs, tests/mpi_inject_families.rs.

## How it was run

cargo test -p nexus-runtime --lib --test mpi_inject_http --test mpx_follow_up --test mpx_think --test mpi_inject_families

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 902, failed 2, skipped 4 (tests); exit code 101; duration 26.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `578b3259aa01` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_200506Z_runtime-mpx-tool_578b325`
