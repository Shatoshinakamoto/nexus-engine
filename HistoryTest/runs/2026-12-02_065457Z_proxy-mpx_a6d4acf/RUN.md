# 2026-12-02_065457Z_proxy-mpx_a6d4acf — MPX-4 proxy: follow-ups, context updates, extend_tokens

- **Date (UTC) / duration:** 2026-12-02T06:54:57Z / 13.3 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** a6d4acf794171d62eed4146e2c95b8c5ca4ccbf8 / not recorded
- **Area / components under test:** proxy-mpx (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-proxy library and integration tests, including the new inject_restart_mode_attaches_follow_ups_and_context_updates (fake Ollama: follow-up waits for done_reason stop and is sent as a second request into the same response; context update framed; num_predict raised; bad fields refused) and the native passthrough of the new fields.

## How it was run

cargo test -p nexus-proxy

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 70, failed 0, skipped 0 (tests); exit code 0; duration 13.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a6d4acf79417` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_065457Z_proxy-mpx_a6d4acf`
