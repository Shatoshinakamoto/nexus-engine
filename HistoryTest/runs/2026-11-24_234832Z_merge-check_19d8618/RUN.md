# 2026-11-24_234832Z_merge-check_19d8618 — PR #25 pre-merge checks: cargo, npm, desktop

- **Date (UTC) / duration:** 2026-11-24T23:48:32Z / not recorded
- **Requested by / task or thread:** merge open PRs thread
- **Commit / branch / PR:** 19d8618 / #25
- **Area / components under test:** merge-check (integration test)
- **Machine:** cloud container

## What was tested and why

Pre-merge test of PR #25 (Docker build fix, container token, --help exit codes) at its head, which already contained main.

## How it was run

cargo test --workspace; npm ci --ignore-scripts && npm run build && npm test; npm ci in claude-ui and claude-rust then npm run desktop:test; docs-tests, unx-plan-check, coverage-audit --check

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

cargo 258 passed 0 failed; npm 106+9+6+34 passed; desktop 130+27 passed; docs checks OK. Docker image build was not re-run here (the PR records its own Gate 5 run).

passed 570, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `19d8618` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pr25-cargo.log`: log of the run
- `logs/pr25-desktop.log`: log of the run
- `logs/pr25-npm.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_234832Z_merge-check_19d8618`
