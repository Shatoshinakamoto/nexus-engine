# 2026-12-07_214941Z_nexus-cli-agent_8b0f7b1 — CLI-6 tool client + DEV-18 think budget unit tests

- **Date (UTC) / duration:** 2026-12-07T21:49:41Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI (CLI-6, DEV-18)
- **Commit / branch / PR:** 8b0f7b1690d90fd9e31f6ae77f274f6248cfbea1 / not recorded
- **Area / components under test:** nexus-cli-agent (unit test)
- **Machine:** cloud container

## What was tested and why

agent_tools (routing, only routed tools, per-call yes, plan readonly, held-call approval id), agent_cli, chat.rs thinkTokens bounds; claude-ui think-budget, compare, develop tests and typecheck

## How it was run

cargo test -p claude-rust-core --lib -- chat::tests agent_ ; npx tsx --test tests/think-budget.test.ts tests/compare.test.ts tests/develop.test.ts ; npm run typecheck

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rust 28/28 pass; UI 37/37 pass; typecheck clean

passed 65, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `8b0f7b1690d9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cargo-unit.log`: log of the run
- `logs/ui-unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_214941Z_nexus-cli-agent_8b0f7b1`
