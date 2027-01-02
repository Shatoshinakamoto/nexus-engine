# 2026-12-26_163407Z_ci-replay_c1e8523 — Local replay of the Actions jobs for uncensored variants

- **Date (UTC) / duration:** 2026-12-26T16:34:07Z / not recorded
- **Requested by / task or thread:** thread Add one-click uncensored model conversion
- **Commit / branch / PR:** c1e852380d2d74f03e82305c98649ffd79832bbd / not recorded
- **Area / components under test:** ci-replay (other test)
- **Machine:** cloud container

## What was tested and why

The Rust, JavaScript, desktop, Python, bridge and end-to-end jobs of ci.yml on the merged branch, before the first push.

## How it was run

cargo fmt, clippy -D warnings, release build, real-model tests, then the workspace tests (nexus-runtime in batches of 25 test files), one cargo job at a time on 4 vCPU and 15 GB. E2E tiers 1 to 4 side by side. Not run here: the container build, the fuzz job and the Windows job.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rust: 6,192 different tests passed, 148 ignored by design. claude-rust-core 731, claude-ui 734 (3 skipped), Python 341 (4 skipped), end-to-end 234 of 234, Rust and gateway bridge passed.

passed 6192, failed 0, skipped 148.

## Failures and analysis

4 tests in desktop_routes and desktop_tasks_server first stopped at the 16 GiB free-disk floor of the product, because the container had 15 GiB free. With space freed they passed (rerun-disk).

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `c1e852380d2d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ci/claude-rust-core.txt`: log of the run
- `logs/ci/clippy.log`: log of the run
- `logs/ci/old1.log`: log of the run
- `logs/ci/old2.log`: log of the run
- `logs/ci/python-tests.txt`: log of the run
- `logs/ci/real.log`: log of the run
- `logs/ci/release.log`: log of the run
- `logs/ci/rerun-disk.log`: log of the run
- `logs/ci/rest.log`: log of the run
- `logs/ci/rt-aa.log`: log of the run
- `logs/ci/rt-ab.log`: log of the run
- `logs/ci/rt-ac.log`: log of the run
- `logs/ci/rt-ad.log`: log of the run
- `logs/ci/rt-ae.log`: log of the run
- `logs/ci/rt-af.log`: log of the run
- `logs/ci/rt-ag.log`: log of the run
- `logs/ci/rt-ah.log`: log of the run
- `logs/ci/rt-ai.log`: log of the run
- `logs/ci/rt-doc.log`: log of the run
- `logs/ci/rt-lib.log`: log of the run
- `logs/ci/summary.txt`: log of the run
- `logs/ci/tier1.log`: log of the run
- `logs/ci/tier2.log`: log of the run
- `logs/ci/tier3.log`: log of the run
- `logs/ci/tier4.log`: log of the run
- `logs/ci/ui-tests.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_163407Z_ci-replay_c1e8523`
