# 2026-12-27_000013Z_browser-agent_1198593 — Pull request 608 after merging main (#589, #601, #612): proxy, desktop core, window tests

- **Date (UTC) / duration:** 2026-12-27T00:00:13Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 1198593fc63ddcb05598583f7557c9a215325ab2 / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

Everything the pull request touches, on the merged version.

## How it was run

cargo test --locked for nexus-proxy, the egress audit of nexus-runtime and claude-rust-core; npm run typecheck and npm test in claude-ui and claude-rust. The method count in claude-rust/core/src/methods.rs was corrected from 126 to 130 before the desktop core ran.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-proxy 698 passed (19 ignored), egress audit 2, claude-rust-core 894 passed (25 ignored), claude-ui 833 passed (2 skipped), claude-rust npm tests 51 passed.

passed 2478, failed 0, skipped not counted.

## Failures and analysis

none in the final runs; a first desktop core run ended because the disk was full

## Verdict: pass

No reason recorded.

## How to reproduce

the commands above

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mrg/desktop-core.log`: log of the run
- `logs/mrg/egress-audit.log`: log of the run
- `logs/mrg/proxy.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_000013Z_browser-agent_1198593`
