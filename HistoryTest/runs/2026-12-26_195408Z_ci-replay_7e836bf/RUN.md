# 2026-12-26_195408Z_ci-replay_7e836bf — Local replay after merging main with #606

- **Date (UTC) / duration:** 2026-12-26T19:54:08Z / not recorded
- **Requested by / task or thread:** thread Add one-click uncensored model conversion
- **Commit / branch / PR:** 7e836bf665568f153e5383cc60dfb52866049108 / not recorded
- **Area / components under test:** ci-replay (other test)
- **Machine:** cloud container

## What was tested and why

Everything the merge of #606 changed: lint and release build of the workspace, all nexus-runtime tests, nexus-distil and the packages beside it, desktop core, claude-ui, Python and E2E tiers 1 to 4.

## How it was run

One cargo job at a time; nexus-runtime in batches of 25 test files. Packages that #606 did not change were not tested again (run 2026-12-26_184658Z_ci-replay_0da81ec has them), nor the 5 real-model tests, the container build, the fuzz job and the Windows job.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rust: 4193 passed, 1 failed, 122 ignored by design. claude-ui 819, claude-rust-core, Python and end-to-end 234 of 234 passed.

passed 4193, failed 1, skipped 122.

## Failures and analysis

cap421_idle_suspension_releases_weight_pages woke in 35 ms in the batch run (limit 25 ms). It then passed in 2 of 2 repeats of its whole file. Samples on this branch and on main overlap (wake-samples.txt), so the branch does not explain the miss; tests running beside it are the likely cause. The test was not changed.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `7e836bf66556` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec7/clippy.log`: log of the run
- `logs/rec7/crc.log`: log of the run
- `logs/rec7/e2e.log`: log of the run
- `logs/rec7/python-tests.txt`: log of the run
- `logs/rec7/release.log`: log of the run
- `logs/rec7/rest.log`: log of the run
- `logs/rec7/rt-aa.log`: log of the run
- `logs/rec7/rt-ab.log`: log of the run
- `logs/rec7/rt-ac.log`: log of the run
- `logs/rec7/rt-ad.log`: log of the run
- `logs/rec7/rt-ae.log`: log of the run
- `logs/rec7/rt-af.log`: log of the run
- `logs/rec7/rt-ag.log`: log of the run
- `logs/rec7/rt-ah.log`: log of the run
- `logs/rec7/rt-ai.log`: log of the run
- `logs/rec7/rt-aj.log`: log of the run
- `logs/rec7/rt-lib.log`: log of the run
- `logs/rec7/summary.txt`: log of the run
- `logs/rec7/ui-tests.txt`: log of the run
- `logs/rec7/wake-nexus-engine-1.log`: log of the run
- `logs/rec7/wake-nexus-engine-2.log`: log of the run
- `logs/rec7/wake-nx-main-1.log`: log of the run
- `logs/rec7/wake-nx-main-2.log`: log of the run
- `logs/rec7/wake-samples.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_195408Z_ci-replay_7e836bf`
