# 2026-11-30_192902Z_claude-rust_8431094 — claude-rust workspace tests with the .nxu bridge actions

- **Date (UTC) / duration:** 2026-11-30T19:29:02Z / 12.5 s
- **Requested by / task or thread:** Bring all new features into the desktop app
- **Commit / branch / PR:** 84310942f29a460a81403f63f8c55c0e1c80a574 / claude/project-thread-sygs2g
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Shell core: 65 runtime actions, 23 sensitive, endpoint table and dialog text for updateVerify / aggregateStart; parity fixtures regenerated from the TypeScript side.

## How it was run

cargo test --workspace in claude-rust.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 198, failed 0, skipped 0 (tests); exit code 0; duration 12.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-rust && cargo test --workspace

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_192902Z_claude-rust_8431094`
