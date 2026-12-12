# 2026-12-08_190000Z_drive-safeguards_8883a36 — PC-DRV-16 + DRV-10 re-hash: 671B slice-run 3 sweeps, 4 workers

- **Date (UTC) / duration:** 2026-12-08T19:00:00Z / 9894.0 s
- **Requested by / task or thread:** single PC pass 2026-12 (STORAGE-AND-DIAGNOSTICS 6)
- **Commit / branch / PR:** 8883a362 / not recorded
- **Area / components under test:** drive-safeguards (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

PC-DRV-16 (0 wrong slice digests) after a DRV-10 ledger re-hash of the source shards

## How it was run

drv\run-drv16.ps1: integrity-check --max-age-days 0, then slice-run --workers 4 --sweeps 3 --drive-health --auto-throttle; release build at 8883a362; model read-only

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Re-hash before trusting (DRV-10 ledger from 2026-12-07, --max-age-days 0): 8 of 9 Q4_K_M source shards unchanged; shard 6 read_mismatch (one read returned 94b3b280..., the confirming read matched the ledger 7743bdc6...): the file is intact, one read came back wrong.
PC-DRV-16, slice-run --workers 4 --sweeps 3 --drive-health --auto-throttle on the 671B Q4_K_M source (121 slices, 404 GB per sweep, budget 40.9 GB, peak private 36.6 GB, budget never exceeded, min available RAM 55 GB): full coverage in all 3 sweeps, 0 non-finite slices; sweep times 646 s (0.58 GiB/s), 6,041 s (0.06 GiB/s, drive slowdown), 1,660 s (0.23 GiB/s). Determinism 232 matched / 10 mismatched over 8 slice groups (blk.5/6/23/31/33/48 experts, blk.6/29 core); every mismatch re-read correctly ("transient"), odd sweeps spread over 0, 1 and 2. Pass condition (0 wrong slice digests) NOT met: 10 of 242 vs 4 of 242 on 2026-12-07. Together with the shard-6 read mismatch this keeps RAM (XMP, 4 DIMMs, no ECC) as the lead; the owner's memory test / XMP-off step is still open. Report detail: the storage.config.auto_throttle block in slice-run.json prints high_pct/low_pct/sustained_s as 0 while enabled is true (check whether that is only reporting).

passed 0, failed 2, skipped not counted; duration 9894.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `8883a362` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/meta.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/slice-run.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_190000Z_drive-safeguards_8883a36`
