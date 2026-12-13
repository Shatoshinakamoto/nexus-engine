# 2026-12-13_150119Z_emb-part2-studies_3cd8d16 — EMB-30b: part-2 studies re-run with the RNG choice fix (high bits)

- **Date (UTC) / duration:** 2026-12-13T15:01:19Z / 17.0 s
- **Requested by / task or thread:** thread Build NXDB and embodied AI databases (EMB-30b)
- **Commit / branch / PR:** 3cd8d168b489808dff12182815d12e6426991e0a / not recorded
- **Area / components under test:** emb-part2-studies (bench test)
- **Machine:** cloud container

## What was tested and why

Re-runs the Embodied DB Part 2 pre-build studies (EMB-21, 24, 27, 28, 30, 31, 33) after EMB-30b: Rng::usize drew choices from a 64-bit LCG's low bits (next % bound), whose lowest bit alternates, so with an even bound every choice had one parity. Found while mirroring EMB-30 on NXDB (nexus-database NXDB-58.30, bench M): the published EMB-30 result (19/400 vs 400/400 at 150 ms) drew only slow edges. Compare with run 2026-12-09_204329Z_emb-part2-studies_dd4a5f1 (same studies, old generator).

## How it was run

Same command as the earlier run, debug profile is not needed: cargo run --release -p nexus-embodb --example emb_part2_studies, offline, cloud container. Only Rng::usize changed (multiply-shift on the high 32 bits); seeds, sizes and models unchanged.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Changed by the fix: EMB-30 fixed 150 ms flaky 400/400 -> 181/400, learned 19/400 -> 24/400 with 113.9 s of waiting (was 187.5 s); EMB-31 random walk coverage 27.7 % -> 93.4 % (novelty frontier 100 % both), so curiosity's gain over a random walk is 6.6 points, not 72; EMB-27 blind probe 2,488 -> 2,057 steps vs atlas routes 494 -> 423 (4.9x, was 5.0x), 116 of 120 goals reachable (was 120); EMB-21 partial items 928 -> 865, same 48 batches caught. Unchanged (no choice draws): EMB-24, EMB-28, EMB-33.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 17.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git checkout 3cd8d168b && cargo run --release -p nexus-embodb --example emb_part2_studies

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_150119Z_emb-part2-studies_3cd8d16`
