# 2026-12-05_200449Z_runtime-mpx-tool-real_578b325 — Late tool result on Qwen 2.5 0.5B: tool call, result attached after the turn, answer in the same stream

- **Date (UTC) / duration:** 2026-12-05T20:04:49Z / 15.3 s
- **Requested by / task or thread:** Mid-prompt extensions thread, MPX-8
- **Commit / branch / PR:** 578b3259aa011acfea372209029ac00bf58fe88e / not recorded
- **Area / components under test:** runtime-mpx-tool-real (e2e test)
- **Machine:** cloud container

## What was tested and why

MPX-8: Qwen 2.5 0.5B Instruct Q8_0 gets one tool (get_weather) and is asked for the temperature in Paris. The tool result is queued with as=tool_result, when=after_answer. Checks: the model wrote a get_weather tool call; the result entered after that turn ended on its stop token, in the same stream; the continuation equals a fresh session whose prompt already held both turns, token for token (greedy); the answer uses the result (21).

## How it was run

NEXUS_REAL_TOOL_MODEL=<models>/qwen2.5-0.5b-instruct-gguf/qwen2.5-0.5b-instruct-q8_0.gguf (Qwen/Qwen2.5-0.5B-Instruct-GGUF, not committed), release build, 4 CPU cores.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 15.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_200449Z_runtime-mpx-tool-real_578b325`
