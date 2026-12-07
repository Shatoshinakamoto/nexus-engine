# 2026-12-07_202800Z_arena-pc-pass_59b3b11 — Arena PC pass: prefix flights, shortest-first admission, compressed KV, shared tiles, AR-C4 disk gate (5900X)

- **Date (UTC) / duration:** 2026-12-07T20:28:00Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 59b3b114 / not recorded
- **Area / components under test:** arena-pc-pass (bench test)
- **Machine:** user PC (Windows)

## What was tested and why

Owner-PC confirmation of the cloud-built arena items: AR-20, R9, compressed KV (f16/int8c), shared-prefix tiles, AR-C4 NXWP cost gate on the A: NVMe

## How it was run

Remote session on the owner's PC: worktree of main 59b3b114 on A:, release build, probes and real tests listed in results; raw logs kept on the PC (A:\nexus-tests\arena-pc\out)

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

A PASS (cold burst 30.8/32.8 s -> 5.0/4.6 s); B PASS (short mean 29.2 -> 15.2 s, long +3%); C PASS 6/6 (0.98x overall; long prompts SmolLM 0.58-0.65x = watch item); D PARTIAL (Qwen prefill ~5% faster, SmolLM and 8-request batch no change); E FAIL as designed (disk 3.9 GB/s vs break-even 185-251 MB/s).

passed 3, failed 1, skipped 1.

## Failures and analysis

E: gate fails on NVMe, so AR-C4 stays unbuilt. D: no gain on SmolLM or the short shared batch on this CPU.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `59b3b114` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pcres/pc-arena-pass.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_202800Z_arena-pc-pass_59b3b11`
