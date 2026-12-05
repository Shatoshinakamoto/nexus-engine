# 2026-11-29_060000Z_ollama_df7b3cf - Size ladder run 1 (7.6B-20.9B): linked and native .nxm conversion, sliced loads

- **Category:** disk-throughput
- **Date (UTC):** 2026-11-29T06:00:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** df7b3cfc809aec573cabd68327f4fe3856cd2b3d / claude/project-thread-j2yktk
- **Verdict of the source run:** partial
- **Source run (full record):** [2026-11-29_060000Z_ollama_df7b3cf](../../runs/2026-11-29_060000Z_ollama_df7b3cf/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

linked create/verify and auto loads pass on all 5

passed not counted, failed not counted, skipped not counted.

## What was measured and why

Five local models: linked .nxm create/verify, native compile-nxm, automatic-budget full-decode sliced load, pressure run.

## Setup

bench_sizes.py driver with Measure-Run.ps1 (peak private memory, 60 GB cap)

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `A:\nexus-600b\bench (owner PC)` on 2026-11-30T03:54:07Z.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** user PC (Windows)
- **cpu:** Ryzen 9 5900X
- **ram:** 96 GB
- **disk:** A: NVMe
- **os:** Windows 11 Pro 26300

### Commands

```
The exact command was not recorded for this run.
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| peak_inflight_bytes | 1860173824 |  | logs/size-ladder/bench__m07__slice-auto.json | peak_inflight_bytes |
| wall_s | 130.6 |  | logs/size-ladder/bench__m07__slice-auto.json | sweeps[0].wall_s |
| gib_per_s | 0.0641 |  | logs/size-ladder/bench__m07__slice-auto.json | sweeps[0].gib_per_s |
| wall_s | 17.7 |  | logs/size-ladder/bench__m07__slice-auto.json | sweeps[1].wall_s |
| gib_per_s | 0.471 |  | logs/size-ladder/bench__m07__slice-auto.json | sweeps[1].gib_per_s |
| read_ms | 12273.6 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[0].read_ms |
| read_ms | 27035.2 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[1].read_ms |
| read_ms | 28915.0 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[2].read_ms |
| read_ms | 29649.8 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[3].read_ms |
| read_ms | 29719.6 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[4].read_ms |
| read_ms | 29766.6 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[5].read_ms |
| read_ms | 29840.7 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[6].read_ms |
| read_ms | 29909.0 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[7].read_ms |
| read_ms | 23033.8 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[8].read_ms |
| read_ms | 20634.8 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[9].read_ms |
| read_ms | 19971.0 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[10].read_ms |
| read_ms | 20073.0 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[11].read_ms |
| read_ms | 21633.9 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[12].read_ms |
| read_ms | 20583.4 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[13].read_ms |
| read_ms | 20818.7 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[14].read_ms |
| read_ms | 21609.2 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[15].read_ms |
| read_ms | 21092.2 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[16].read_ms |
| read_ms | 22496.1 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[17].read_ms |
| read_ms | 20929.0 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[18].read_ms |
| read_ms | 21520.8 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[19].read_ms |
| read_ms | 21445.3 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[20].read_ms |
| read_ms | 20538.3 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[21].read_ms |
| read_ms | 22424.6 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[22].read_ms |
| read_ms | 23335.1 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[23].read_ms |
| read_ms | 21079.6 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[24].read_ms |
| read_ms | 21591.3 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[25].read_ms |
| read_ms | 21966.9 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[26].read_ms |
| read_ms | 20771.6 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[27].read_ms |
| read_ms | 21812.6 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[28].read_ms |
| read_ms | 22252.1 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[29].read_ms |
| read_ms | 22134.1 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[30].read_ms |
| read_ms | 21356.5 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[31].read_ms |
| read_ms | 17980.9 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[32].read_ms |
| read_ms | 22449.3 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[33].read_ms |
| read_ms | 22037.6 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[34].read_ms |
| read_ms | 20972.9 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[35].read_ms |
| read_ms | 22944.6 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[36].read_ms |
| read_ms | 22062.0 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[37].read_ms |
| read_ms | 20905.5 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[38].read_ms |
| read_ms | 23646.3 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[39].read_ms |
| read_ms | 22559.7 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[40].read_ms |
| read_ms | 9313.5 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[41].read_ms |
| read_ms | 5815.1 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[42].read_ms |
| read_ms | 9029.0 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[43].read_ms |
| read_ms | 7787.5 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[44].read_ms |
| read_ms | 7203.2 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[45].read_ms |
| read_ms | 6049.3 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[46].read_ms |
| read_ms | 6109.3 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[47].read_ms |
| read_ms | 8121.4 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[48].read_ms |
| read_ms | 1014.8 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[49].read_ms |
| read_ms | 617.3 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[50].read_ms |
| read_ms | 858.4 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[51].read_ms |
| read_ms | 856.8 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[52].read_ms |
| read_ms | 1000.4 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[53].read_ms |
| read_ms | 1035.3 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[54].read_ms |
| read_ms | 996.6 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[55].read_ms |
| read_ms | 1054.9 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[56].read_ms |
| read_ms | 289.3 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[57].read_ms |
| read_ms | 889.8 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[58].read_ms |
| read_ms | 890.8 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[59].read_ms |
| read_ms | 1148.2 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[60].read_ms |
| read_ms | 813.4 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[61].read_ms |
| read_ms | 986.1 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[62].read_ms |
| read_ms | 1073.0 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[63].read_ms |
| read_ms | 1104.5 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[64].read_ms |
| read_ms | 1231.7 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[65].read_ms |
| read_ms | 931.5 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[66].read_ms |
| read_ms | 888.7 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[67].read_ms |
| read_ms | 993.7 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[68].read_ms |
| read_ms | 988.9 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[69].read_ms |
| read_ms | 1184.4 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[70].read_ms |
| read_ms | 947.8 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[71].read_ms |
| read_ms | 1005.3 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[72].read_ms |
| read_ms | 949.6 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[73].read_ms |
| read_ms | 1046.9 |  | logs/size-ladder/bench__m07__slice-auto.json | slices[74].read_ms |

120 more rows are in `metrics.json`.

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

native compile-nxm failed on all (F2 extension sniffing, fixed); retry on 7.6B passed 80 GB of RAM after 40 min and was stopped (F5, open); 7.6B pressure run shredded a slice to 2 KiB (F4, fixed); timings contaminated by a concurrent fuse

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 6237 | `11ac6aec3a87a653` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 178 | `633f9c9432c603e2` |
| `run/logs/size-ladder/bench__m07-convert-linked-create.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m07-convert-linked-create.out` | 177 | `cf75d4bb4baa1448` |
| `run/logs/size-ladder/bench__m07-convert-linked-verify.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m07-convert-linked-verify.out` | 448 | `77057941f3dce7c9` |
| `run/logs/size-ladder/bench__m07-convert-native-q8.err` | 101 | `5cb3189b27c8a5a1` |
| `run/logs/size-ladder/bench__m07-convert-native-q8.out` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m07-slice-auto-fulldecode.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m07-slice-auto-fulldecode.out` | 1164 | `0b4663db49e0a308` |
| `run/logs/size-ladder/bench__m07-slice-pressure.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m07-slice-pressure.out` | 937 | `1a669f04ac14395a` |
| `run/logs/size-ladder/bench__m07__slice-auto.json` | 37672 | `0e936e532f189343` |
| `run/logs/size-ladder/bench__m07__slice-pressure.json` | 18726 | `fb16d37d556082bb` |
| `run/logs/size-ladder/bench__m18-convert-linked-create.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m18-convert-linked-create.out` | 177 | `baf086fa2a615fb0` |
| `run/logs/size-ladder/bench__m18-convert-linked-verify.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m18-convert-linked-verify.out` | 448 | `b0eeaf9acab0ca25` |
| `run/logs/size-ladder/bench__m18-convert-native-q8.err` | 101 | `91f6d2096455bcae` |
| `run/logs/size-ladder/bench__m18-convert-native-q8.out` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m18-slice-auto-fulldecode.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m18-slice-auto-fulldecode.out` | 1160 | `329cebb89a162b21` |
| `run/logs/size-ladder/bench__m18-slice-pressure.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m18-slice-pressure.out` | 936 | `db5fe8f6727d6c86` |
| `run/logs/size-ladder/bench__m18__slice-auto.json` | 41652 | `1a6daa6fdd9f2493` |
| `run/logs/size-ladder/bench__m18__slice-pressure.json` | 20846 | `36d506d3ce2b15a3` |
| `run/logs/size-ladder/bench__m19-convert-linked-create.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m19-convert-linked-create.out` | 177 | `3ac5147a16faef10` |
| `run/logs/size-ladder/bench__m19-convert-linked-verify.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m19-convert-linked-verify.out` | 448 | `d71f8e3706f678f3` |
| `run/logs/size-ladder/bench__m19-convert-native-q8-retry.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m19-convert-native-q8-retry.out` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m19-convert-native-q8.err` | 101 | `5d8ed9687a82469d` |
| `run/logs/size-ladder/bench__m19-convert-native-q8.out` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m19-slice-auto-fulldecode.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m19-slice-auto-fulldecode.out` | 1160 | `47908f3b72251de0` |
| `run/logs/size-ladder/bench__m19-slice-pressure.err` | 156 | `13c16707c29e00c2` |
| `run/logs/size-ladder/bench__m19-slice-pressure.out` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m19__slice-auto.json` | 23015 | `cbf8037b4483277c` |
| `run/logs/size-ladder/bench__m47-convert-linked-create.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m47-convert-linked-create.out` | 177 | `2e077b49509ba3df` |
| `run/logs/size-ladder/bench__m47-convert-linked-verify.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m47-convert-linked-verify.out` | 448 | `ea269b29da150abe` |
| `run/logs/size-ladder/bench__m47-convert-native-q8.err` | 102 | `c4cd20aa175e247c` |
| `run/logs/size-ladder/bench__m47-convert-native-q8.out` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m47-slice-auto-fulldecode.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m47-slice-auto-fulldecode.out` | 1164 | `63da75a22894b238` |
| `run/logs/size-ladder/bench__m47-slice-pressure.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m47-slice-pressure.out` | 1320 | `0f29f872e933afb0` |
| `run/logs/size-ladder/bench__m47__slice-auto.json` | 37885 | `c2d4049f646fc261` |
| `run/logs/size-ladder/bench__m47__slice-pressure.json` | 20004 | `c12f33e7f323ee31` |
| `run/logs/size-ladder/bench__m48-convert-linked-create.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m48-convert-linked-create.out` | 177 | `6cf420adfcf92641` |
| `run/logs/size-ladder/bench__m48-convert-linked-verify.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m48-convert-linked-verify.out` | 448 | `3acb7b6d8a6e435c` |
| `run/logs/size-ladder/bench__m48-convert-native-q8.err` | 101 | `9462803558a85f98` |
| `run/logs/size-ladder/bench__m48-convert-native-q8.out` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m48-slice-auto-fulldecode.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m48-slice-auto-fulldecode.out` | 1168 | `c91cb257a0ae05c5` |
| `run/logs/size-ladder/bench__m48-slice-pressure.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder/bench__m48-slice-pressure.out` | 1128 | `4f5ac8bf2ba1aa59` |
| `run/logs/size-ladder/bench__m48__slice-auto.json` | 37494 | `8ceb5e517fb5a6a2` |
| `run/logs/size-ladder/bench__m48__slice-pressure.json` | 19288 | `0e8c690861d16c6a` |
| `run/logs/size-ladder/bench__results.jsonl` | 3102 | `916e03b9b6ac8683` |
| `run/results/summary.txt` | 328 | `db5356c69301583c` |

## How to reproduce

docs/qa/real-run/w8-600b.md item 14-15

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-29_060000Z_ollama_df7b3cf`
