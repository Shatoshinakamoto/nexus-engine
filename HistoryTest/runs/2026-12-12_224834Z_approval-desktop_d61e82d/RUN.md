# 2026-12-12_224834Z_approval-desktop_d61e82d — NTI-86 desktop: claude-ui unit tests

- **Date (UTC) / duration:** 2026-12-12T22:48:34Z / 21.4 s
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** d61e82d76fa6ef5f6b6ab4ec46a3942501fd2829 / not recorded
- **Area / components under test:** approval-desktop (unit test)
- **Machine:** cloud container

## What was tested and why

NTI-86 desktop part, window side: Ask me first setting (validate, config diff, launch preview), catalog requires_approval mapping, preview bridge gatewayApprovals, and the whole claude-ui unit suite (tests/*.test.ts) after the change, incl. the new tests/held-tool-calls.test.ts.

## How it was run

npm test in claude-ui (tsx --test with the raw-import hooks).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 510, failed 1, skipped 3 (tests); exit code 1; duration 21.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

cd claude-ui && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_224834Z_approval-desktop_d61e82d`
