# 2026-12-26_185317Z_runtime_d49b80f — nexus-runtime unit tests on the merged branch

- **Date (UTC) / duration:** 2026-12-26T18:53:17Z / not recorded
- **Requested by / task or thread:** thread Add one-click uncensored model conversion
- **Commit / branch / PR:** d49b80f51afc14914ba5180b3cd73063e9653c45 / not recorded
- **Area / components under test:** runtime (other test)
- **Machine:** cloud container

## What was tested and why

The unit tests of the nexus-runtime library and programs, uncensor tests included. Completes run 2026-12-26_184658Z_ci-replay_0da81ec, whose log of this step was overwritten.

## How it was run

cargo test -p nexus-runtime --lib --bins --no-fail-fast

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1,799 passed, 0 failed, 10 ignored by design.

passed 1799, failed 0, skipped 10.

## Failures and analysis

None.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `d49b80f51afc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec6/rt-lib.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_185317Z_runtime_d49b80f`
