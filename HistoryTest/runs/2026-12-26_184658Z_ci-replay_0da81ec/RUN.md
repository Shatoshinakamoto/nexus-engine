# 2026-12-26_184658Z_ci-replay_0da81ec — Local replay of the Actions jobs on the merged branch (with #602)

- **Date (UTC) / duration:** 2026-12-26T18:46:58Z / not recorded
- **Requested by / task or thread:** thread Add one-click uncensored model conversion
- **Commit / branch / PR:** 0da81ec56e9e2e81fd4570269dc40e2a57817978 / not recorded
- **Area / components under test:** ci-replay (other test)
- **Machine:** cloud container

## What was tested and why

The Rust, JavaScript, desktop, Python and end-to-end jobs of ci.yml on the branch after merging main with #599, #600 and #602.

## How it was run

clippy -D warnings, release build, real-model tests, workspace tests (nexus-runtime in batches of 25 test files), claude-rust core, claude-ui, Python, E2E tiers 1 to 4 with the new release programs. The three website pages changed after the Rust merge commit; no code did. Not run here: the container build, the fuzz job and the Windows job.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rust: 4489 different tests passed, 139 ignored by design. claude-rust-core 862, claude-ui 807 (3 skipped), Python passed (4 skipped), end-to-end 234 of 234.

passed 4489, failed 0, skipped 139.

## Failures and analysis

cap421_idle_suspension_releases_weight_pages first woke in 34 ms (limit 25 ms) while a C++ compile used the CPU. Its whole test file passed 125 of 125 on the quiet machine (rerun-cap421).

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `0da81ec56e9e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec5/claude-rust-core.txt`: log of the run
- `logs/rec5/clippy.log`: log of the run
- `logs/rec5/python-tests.txt`: log of the run
- `logs/rec5/real.log`: log of the run
- `logs/rec5/release.log`: log of the run
- `logs/rec5/rerun-cap421.log`: log of the run
- `logs/rec5/rest.log`: log of the run
- `logs/rec5/rt-aa.log`: log of the run
- `logs/rec5/rt-ab.log`: log of the run
- `logs/rec5/rt-ac.log`: log of the run
- `logs/rec5/rt-ad.log`: log of the run
- `logs/rec5/rt-ae.log`: log of the run
- `logs/rec5/rt-af.log`: log of the run
- `logs/rec5/rt-ag.log`: log of the run
- `logs/rec5/rt-ah.log`: log of the run
- `logs/rec5/rt-ai.log`: log of the run
- `logs/rec5/rt-aj.log`: log of the run
- `logs/rec5/rt-doc.log`: log of the run
- `logs/rec5/summary.txt`: log of the run
- `logs/rec5/tier1.log`: log of the run
- `logs/rec5/tier2.log`: log of the run
- `logs/rec5/tier3.log`: log of the run
- `logs/rec5/tier4.log`: log of the run
- `logs/rec5/ui-tests.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_184658Z_ci-replay_0da81ec`
