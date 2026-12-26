# 2026-12-26_225506Z_merge-main-nti153_789ef7c — Main (37 commits) merged into the NTI-153 branch before the push

- **Date (UTC) / duration:** 2026-12-26T22:55:06Z / not recorded
- **Requested by / task or thread:** NTI-153
- **Commit / branch / PR:** 789ef7cfe86c6af3d9f37a42683c04900eacb675 / not recorded
- **Area / components under test:** merge-main-nti153 (unit test)
- **Machine:** cloud container

## What was tested and why

Checks of pull request 587 after merging main again.

## How it was run

Debug build on 4 cloud cores.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Runtime library, privacy and network audit tests 1813 passed, 10 ignored; end-to-end tiers 1 and 2: 200 passed; Python tests, clippy, fmt, lock file and documentation checks passed.

passed 2013, failed 0, skipped 10.

## Failures and analysis

A first run of the end-to-end tiers had 11 failures in tier 1 and more in tier 2 because the programs they call had been deleted to free disk space; after building them both tiers pass.

## Verdict: pass

All checks pass on the merged code.

## How to reproduce

Check out commit `789ef7cfe86c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/clippy3.log`: log of the run
- `logs/fm3.log`: log of the run
- `logs/t1.log`: log of the run
- `logs/t2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225506Z_merge-main-nti153_789ef7c`
