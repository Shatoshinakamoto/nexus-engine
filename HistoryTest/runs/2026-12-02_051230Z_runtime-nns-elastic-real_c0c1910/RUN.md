# 2026-12-02_051230Z_runtime-nns-elastic-real_c0c1910 — NNS-9 elastic precision, second policy, Granite 4 Tiny off/2/4/8 GiB

- **Date (UTC) / duration:** 2026-12-02T05:12:30Z / 960.0 s
- **Requested by / task or thread:** NNS-9
- **Commit / branch / PR:** c0c19105 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-elastic-real (eval test)
- **Machine:** cloud container

## What was tested and why

Same check after slower rebalancing and releasing demoted experts' pages.

## How it was run

One process per setting: off, budget=2, 4, 8 GiB.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

off: ppl 10.794, 267 ms/token, RSS 7,100 MiB. 2 GiB: 10.911, 555 ms, 4,335 MiB. 4 GiB: 10.680, 359 ms, 6,253 MiB. 8 GiB: 10.788, 282 ms, 6,642 MiB. Peak RSS 7,150 MiB in every row.

passed 4, failed 0, skipped not counted; duration 960.0 s.

## Failures and analysis

Peak stayed at the model size: loading reads every page once, and expert pages were not released until each expert was first used. Fixed in the final policy.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `c0c19105` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/granite1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_051230Z_runtime-nns-elastic-real_c0c1910`
