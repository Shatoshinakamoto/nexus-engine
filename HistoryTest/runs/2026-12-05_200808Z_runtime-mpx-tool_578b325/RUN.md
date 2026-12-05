# 2026-12-05_200808Z_runtime-mpx-tool_578b325 — MPX-8 integration tests (inject route, follow-ups, think, families) with no-fail-fast

- **Date (UTC) / duration:** 2026-12-05T20:08:08Z / 160.9 s
- **Requested by / task or thread:** Mid-prompt extensions thread, MPX-8
- **Commit / branch / PR:** 578b3259aa011acfea372209029ac00bf58fe88e / not recorded
- **Area / components under test:** runtime-mpx-tool (unit test)
- **Machine:** cloud container

## What was tested and why

tests/mpi_inject_http.rs (tool_result accepted, picture with a tool result refused), tests/mpx_follow_up.rs, tests/mpx_think.rs, tests/mpi_inject_families.rs, tests/mpx_tool_result.rs (skips without a model), plus the tokenizer unit tests.

## How it was run

cargo test --no-fail-fast -p nexus-runtime --test mpi_inject_http --test mpx_follow_up --test mpx_think --test mpi_inject_families --test mpx_tool_result; then cargo test -p nexus-runtime --lib tokenizer

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 57, failed 0, skipped 0 (tests); exit code 0; duration 160.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_200808Z_runtime-mpx-tool_578b325`
