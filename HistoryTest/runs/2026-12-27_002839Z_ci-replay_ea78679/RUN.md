# 2026-12-27_002839Z_ci-replay_ea78679 — Local checks after merging main into the containment branch

- **Date (UTC) / duration:** 2026-12-27T00:28:39Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ea78679a3eba37c63ca9a2458f57695a781252c3 / not recorded
- **Area / components under test:** ci-replay (integration test)
- **Machine:** cloud container

## What was tested and why

Pull request 596 after merging main (#589 to #618)

## How it was run

claude-ui typecheck, tests, i18n, build, ui-smoke; claude-rust npm test and core tests; root build and tests; coverage audit; nexus-runtime clippy and tool_share_flow; Python tests; E2E tiers 1-4 (3-4 before the #618 merge)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

claude-ui 835 passed 0 failed (2 skipped); ui-smoke 361/361; claude-rust parity 51 and core tests passed; E2E 234/234; Python 350 OK (4 skipped); clippy clean

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `ea78679a3eba` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/merge596-checks.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_002839Z_ci-replay_ea78679`
