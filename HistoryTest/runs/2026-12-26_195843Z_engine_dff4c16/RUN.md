# 2026-12-26_195843Z_engine_dff4c16 — PR 588 after the third merge of main: desktop, script, end-to-end tiers 1 and 2, federation test file

- **Date (UTC) / duration:** 2026-12-26T19:58:43Z / not recorded
- **Requested by / task or thread:** Support security audits for any project
- **Commit / branch / PR:** dff4c165c476a9446ec4d90dbbf5d7c5b127b259 / 588
- **Area / components under test:** engine (integration test)
- **Machine:** cloud container

## What was tested and why

Main moved by one commit (workflows, desktop layout, scripts, one federation test file) after the run 2026-12-26_194027Z_engine_a1a16ab. This run tests what that commit touches.

## How it was run

cargo fmt --check; cargo metadata --locked; claude-ui typecheck, tests and check:i18n; python3 -m unittest discover -s tests; coverage audit and roadmap census --check; run_e2e.py --tier 1 and 2; cargo test -p nexus-federation --test fourth_mode_federation.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

claude-ui 818 passed, 3 skipped. Script tests 350 run, 6 skipped. End to end 200 of 200. Federation file: 6 passed, 2 failed because MariaDB is not installed here.

passed 1368, failed 2, skipped 9.

## Failures and analysis

mysql_read_only_cap_and_credentials and federated_mounts_answer_through_the_airlock need MariaDB 11.4.14, which this machine does not have (test setup, not the product). GitHub's run installs it.

## Verdict: partial

Two tests could not run here because their database program is missing.

## How to reproduce

Check out commit `dff4c165c476` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/e2e-12.log`: log of the run
- `logs/m-fed.log`: log of the run
- `logs/m-ui2.log`: log of the run
- `logs/ut2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_195843Z_engine_dff4c16`
