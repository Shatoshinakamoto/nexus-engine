# 2026-12-06_114800Z_drive-safeguards_acfd9f9 — DRV-16 single-reader slice-run on the owner's PC (671B, 3 sweeps, workers 1)

- **Date (UTC) / duration:** 2026-12-06T11:48:00Z / not recorded
- **Requested by / task or thread:** Archive benchmarks and protect drives (DRV-16)
- **Commit / branch / PR:** acfd9f96b5b16e6956d6924a05e9ea0097f104cc / not recorded
- **Area / components under test:** drive-safeguards (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the rare wrong slice digests (5 in 2420 reads with 4 workers sharing one handle per shard) also appear with one reader. Model: DeepSeek-V3-0324 Q4_K_M 671B on A: (local NVMe). Earlier the same day the file itself hashed the same 10 of 10 times for all 5 affected slices.

## How it was run

nexus-ollama slice-run --workers 1 --sweeps 3, no safeguard flags, build from main acfd9f96; RAM budget 38.5 GiB, 121 slices up to 19723 MiB; report in A:\nexus-tests\drv12\verify\workers1\run2 (SUMMARY.md) on the PC, not copied here.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

determinism_matched 242, determinism_mismatched 0. The 5 previously wrong slices (27 blk.14, 95 blk.48, 5 blk.3, 37 blk.19, 115 blk.58) matched the file digests in all 3 sweeps. Sweeps 1385 s, 2453 s, 877 s (about 79 min, 1129 GiB); 0.27, 0.15, 0.43 GiB/s (0.24 average). Lowest free RAM 63.7 GiB (per-minute samples). Nothing else heavy ran; Windows Defender active; a rustc build in 9 of 79 samples.

passed 242, failed 0, skipped not counted.

## Failures and analysis

none in this run

## Verdict: pass

Zero mismatches with one reader fits concurrency or memory load as the cause but is not proof: at the 4-worker rate (1 in 480), 363 reads would give zero about 47 % of the time.

## How to reproduce

nexus-ollama slice-run --model <671B first shard on A:> --workers 1 --sweeps 3 --out A:\nexus-tests\drv12\verify\workers1\run2\report.json

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_114800Z_drive-safeguards_acfd9f9`
