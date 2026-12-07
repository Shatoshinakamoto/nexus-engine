# 2026-12-07_220622Z_nexus-cli-agent_ce38533 — CLI-5 agent_* unit tests

- **Date (UTC) / duration:** 2026-12-07T22:06:22Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI (CLI-5)
- **Commit / branch / PR:** ce385332699763532fe865b5433175df55550fc0 / not recorded
- **Area / components under test:** nexus-cli-agent (unit test)
- **Machine:** cloud container

## What was tested and why

agent_media (request shapes and ranges, answer sniffing and refusals, new-file writes) plus all agent_cli/agent_tools/agent_stream/agent_auto tests

## How it was run

cargo test -p claude-rust-core --lib agent_

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

test result: ok. 22 passed; 0 failed; 0 ignored; 0 measured; 334 filtered out; finished in 0.28s

passed 22, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `ce3853326997` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cargo-media.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_220622Z_nexus-cli-agent_ce38533`
