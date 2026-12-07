# 2026-12-07_065000Z_drive-safeguards_a87466f — DRV-16: slice-run 4 workers x 3 sweeps with per-worker file handles (671B on A:)

- **Date (UTC) / duration:** 2026-12-07T06:50:00Z / not recorded
- **Requested by / task or thread:** Archive benchmarks and protect drives
- **Commit / branch / PR:** a87466f0 / not recorded
- **Area / components under test:** drive-safeguards (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Checks whether giving each slice-run worker its own file handles (2c7dc1b2) stops the odd wrong slice hashes seen with 4 workers (DRV-16). File is DeepSeek-V3-0324 Q4_K_M 671B on the A: NVMe.

## How it was run

Release build of origin/main a87466f0 in a git worktree on A:. slice-run --workers 4 --sweeps 3, no safeguard flags. 22:50-01:19 PC local time. Wrong slices re-hashed straight from the file afterwards. Full output kept on the PC in A:\nexus-tests\drv12\verify\workers4-ownhandles (SUMMARY.md); not copied here (large).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

determinism_mismatched=5, matched=237: 4 slices read wrong once (slice 75 wrong in sweep 0 so it counts twice). Re-hash from file matched the other two sweeps every time: slice 31 blk.16 experts file ce1596ccba631a55 vs sweep2 224cef493d; slice 75 blk.38 file 43e8c64d62d11214 vs sweep0 cd5779b785; slice 103 blk.52 file 9c222e1bc0288675 vs sweep2 83918b77ba; slice 117 blk.59 file 6ad88be3c20ca07b vs sweep1 601bb94251. The 5 slices wrong in earlier runs (27,95,5,37,115) were right this time. Sweeps 1665/3207/4028 s (8900 s total), 0.23/0.12/0.09 GiB/s, drive counter avg 117 MB/s (about half the 1-worker run). RAM budget 35.6 GiB never exceeded, RAM guard never stepped in, lowest free RAM 41.8 GiB. No other A: job running. Comparison: 4 workers shared handle 5/2420 wrong; 1 worker 0/363; 4 workers own handles 4/363.

passed 237, failed 5, skipped not counted.

## Failures and analysis

slice-run exited 1 (determinism check failed). Bad reads only with several workers, on the large 6-7 GB expert slices, on different slices each run; file is fine. Leading cause: RAM errors under parallel load (4 mixed non-ECC DIMMs at XMP 3200). A buffer-reuse bug in the parallel worker path is not yet ruled out.

## Verdict: fail

owner asked for the PC pass; DRV-16 is the top drive check

## How to reproduce

nexus-ollama slice-run <671B .gguf> --workers 4 --sweeps 3 on the same PC; then re-hash mismatched slices.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_065000Z_drive-safeguards_a87466f`
