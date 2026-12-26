# 2026-12-26_135500Z_runtime-nti153-local-ci_29a44ae — All nexus-runtime tests and the local replay of the Actions checks before the NTI-153 pull request

- **Date (UTC) / duration:** 2026-12-26T13:55:00Z / not recorded
- **Requested by / task or thread:** NTI-153
- **Commit / branch / PR:** 29a44ae9135a0355cfd41e3c5f772ca6d0f98881 / not recorded
- **Area / components under test:** runtime-nti153-local-ci (integration test)
- **Machine:** cloud container

## What was tested and why

Every test program of nexus-runtime (library, programs, 220 integration files) with the docconv feature, plus the other Actions checks that can run in the cloud: clippy, release build, real-model test, end-to-end tiers 1-4, JS, Python and documentation checks.

## How it was run

Debug build in batches of 30 test files, because all linked programs together fill the disk. Five real-model tests are left out here and run in the release build (real.log), as in ci.yml.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3670 passed, 0 failed, 121 ignored; real models 5 passed; end-to-end 234 passed; Python 341 run, 4 skipped.

passed 3670, failed 0, skipped 121.

## Failures and analysis

Two earlier attempts stopped for lack of memory (two builds at once) and disk space; no test had failed.

## Verdict: pass

All parts passed.

## How to reproduce

Check out commit `29a44ae9135a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pytests.log`: log of the run
- `logs/real.log`: log of the run
- `logs/rttests.log`: log of the run
- `logs/tier1.log`: log of the run
- `logs/tier2.log`: log of the run
- `logs/tier3.log`: log of the run
- `logs/tier4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135500Z_runtime-nti153-local-ci_29a44ae`
