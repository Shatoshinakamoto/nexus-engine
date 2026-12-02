# 2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910 — NNS-9 elastic precision, final policy, Granite 4 Tiny off/2/4/6 GiB

- **Date (UTC) / duration:** 2026-12-02T05:29:00Z / 430.0 s
- **Requested by / task or thread:** NNS-9
- **Commit / branch / PR:** c0c19105 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-elastic-real (eval test)
- **Machine:** cloud container

## What was tested and why

Elastic precision on a real MoE with the final policy: quality, speed and resident memory per budget.

## How it was run

One process per setting; RSS read right after load, at the end, and the peak (VmHWM).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

off: ppl 10.794, 262 ms/token, RSS end 7,100 MiB. 2 GiB: ppl 10.911 (+1.1 %), 558 ms/token, end 3,257 MiB. 4 GiB: 10.680 (-1.1 %), 358 ms, 5,188 MiB. 6 GiB: 10.705, 329 ms, 5,535 MiB. Loaded RSS 7,093 MiB and peak about 7,100 MiB in every row.

passed 4, failed 0, skipped not counted; duration 430.0 s.

## Failures and analysis

Peak RSS is set by loading, which reads every page of the file once; elastic precision lowers the steady state, not the load peak. At 2 GiB the cold experts do not fit the copy half of the budget, so copies are rebuilt (2.1x slower).

## Verdict: partial

No reason recorded.

## How to reproduce

Same command on commit c0c19105.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/granite2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/granite2.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910`
