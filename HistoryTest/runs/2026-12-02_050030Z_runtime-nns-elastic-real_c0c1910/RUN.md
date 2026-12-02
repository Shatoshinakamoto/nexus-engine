# 2026-12-02_050030Z_runtime-nns-elastic-real_c0c1910 — NNS-9 elastic precision, first policy (rebalance every 256 uses), Granite 4 Tiny at 2 GiB

- **Date (UTC) / duration:** 2026-12-02T05:00:30Z / 366.0 s
- **Requested by / task or thread:** NNS-9
- **Commit / branch / PR:** c0c19105 / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns-elastic-real (eval test)
- **Machine:** cloud container

## What was tested and why

Elastic precision on a real MoE: do cold experts from 4-bit copies keep quality and cut resident memory?

## How it was run

Granite 4.0 H Tiny Q8_0 .nexus, built-in 199-token passage, budget 2 GiB; first policy: hot set rebuilt every 256 expert uses, pages released only when a copy is built.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Perplexity 10.917 (off 10.794 in the later run), 751 ms/token, end RSS 5,863 MiB, peak 7,267 MiB. 9,780 copies built, 8,971 evicted.

passed 0, failed 1, skipped not counted; duration 366.0 s.

## Failures and analysis

The hot set churned and the copies thrashed, so memory stayed high and decoding was slow. Fixed in the final policy (rebalance every 4,096 uses, release pages of demoted experts, release all expert pages when elastic precision starts).

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `c0c19105` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/granite0.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_050030Z_runtime-nns-elastic-real_c0c1910`
