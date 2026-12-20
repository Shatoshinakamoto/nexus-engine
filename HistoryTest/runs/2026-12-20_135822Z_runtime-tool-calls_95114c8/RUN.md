# 2026-12-20_135822Z_runtime-tool-calls_95114c8 — PC-NXDB-43-1 fix: <tools>-wrapped tool calls parsed

- **Date (UTC) / duration:** 2026-12-20T13:58:22Z / 0.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 95114c8d4ca385016e0dd19af07c0d32f856f645 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-tool-calls (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime tool_calls unit tests incl. new tools_tag_wrapped_call_is_parsed_and_checked (Qwen2.5-Coder-7B wrote <tools>{call}</tools> on the PC)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `95114c8d4ca3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_135822Z_runtime-tool-calls_95114c8`
