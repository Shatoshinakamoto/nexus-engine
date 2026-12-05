# 2026-12-02_071115Z_claude-ui-mpx_4304ee0 — claude-ui unit tests with MPX-5 chat controller tests

- **Date (UTC) / duration:** 2026-12-02T07:11:15Z / 10.5 s
- **Requested by / task or thread:** Mid-prompt extensions thread, MPX-5
- **Commit / branch / PR:** 4304ee038563a7e4548862999fd2fe20aa6f1317 / not recorded
- **Area / components under test:** claude-ui-mpx (unit test)
- **Machine:** cloud container

## What was tested and why

All claude-ui node tests including the new tests/chat-follow-up.test.ts (context-update split, follow-up split at the runtime's position, dropped follow-ups notice, 8-follow-up cap).

## How it was run

npm ci, npm run typecheck, npm test in claude-ui.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 243, failed 0, skipped 0 (tests); exit code 0; duration 10.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4304ee038563` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_071115Z_claude-ui-mpx_4304ee0`
