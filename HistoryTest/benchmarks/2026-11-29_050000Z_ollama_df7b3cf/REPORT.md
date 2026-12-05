# 2026-11-29_050000Z_ollama_df7b3cf - 612B local-models linked .nxm: create, verify, slice-load every component

- **Category:** disk-throughput
- **Date (UTC):** 2026-11-29T05:00:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** df7b3cfc809aec573cabd68327f4fe3856cd2b3d / claude/project-thread-j2yktk
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-29_050000Z_ollama_df7b3cf](../../runs/2026-11-29_050000Z_ollama_df7b3cf/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

create 9m06s; verify valid 21/21 blobs 11m12s; 21/21 components full coverage, no non-finite values, budget never exceeded, ~12 min, peak private 8.7 GB

passed not counted, failed not counted, skipped not counted.

## What was measured and why

Combine 21 local GGUF models (612.0B params, 377.2 GB) into one .nxm v2.1 linked composite, verify every byte, and load each component with the budgeted slice loader. Local model names are removed (owner rule).

## Setup

composite-create with --root for the Ollama and LM Studio stores; composite-verify --verify-linked; slice-run --component local-NN --budget auto --auto-fraction 0.4 --workers 6 --sweeps 1

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `A:\nexus-600b (owner PC)` on 2026-11-30T03:53:56Z.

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
| peak_inflight_bytes | 8494443008 |  | logs/local-612b/local__runs__slice-local-01.json | peak_inflight_bytes |
| wall_s | 53 |  | logs/local-612b/local__runs__slice-local-01.json | sweeps[0].wall_s |
| gib_per_s | 1.11 |  | logs/local-612b/local__runs__slice-local-01.json | sweeps[0].gib_per_s |
| read_ms | 1932.2 |  | logs/local-612b/local__runs__slice-local-01.json | slices[0].read_ms |
| read_ms | 3896.5 |  | logs/local-612b/local__runs__slice-local-01.json | slices[1].read_ms |
| read_ms | 4960.6 |  | logs/local-612b/local__runs__slice-local-01.json | slices[2].read_ms |
| read_ms | 4960.7 |  | logs/local-612b/local__runs__slice-local-01.json | slices[3].read_ms |
| read_ms | 4960.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[4].read_ms |
| read_ms | 4411.2 |  | logs/local-612b/local__runs__slice-local-01.json | slices[5].read_ms |
| read_ms | 4217.0 |  | logs/local-612b/local__runs__slice-local-01.json | slices[6].read_ms |
| read_ms | 3160.2 |  | logs/local-612b/local__runs__slice-local-01.json | slices[7].read_ms |
| read_ms | 3076.3 |  | logs/local-612b/local__runs__slice-local-01.json | slices[8].read_ms |
| read_ms | 3066.6 |  | logs/local-612b/local__runs__slice-local-01.json | slices[9].read_ms |
| read_ms | 4358.5 |  | logs/local-612b/local__runs__slice-local-01.json | slices[10].read_ms |
| read_ms | 3177.5 |  | logs/local-612b/local__runs__slice-local-01.json | slices[11].read_ms |
| read_ms | 6570.7 |  | logs/local-612b/local__runs__slice-local-01.json | slices[12].read_ms |
| read_ms | 3976.5 |  | logs/local-612b/local__runs__slice-local-01.json | slices[13].read_ms |
| read_ms | 3050.3 |  | logs/local-612b/local__runs__slice-local-01.json | slices[14].read_ms |
| read_ms | 372.3 |  | logs/local-612b/local__runs__slice-local-01.json | slices[15].read_ms |
| read_ms | 3516.1 |  | logs/local-612b/local__runs__slice-local-01.json | slices[16].read_ms |
| read_ms | 3748.2 |  | logs/local-612b/local__runs__slice-local-01.json | slices[17].read_ms |
| read_ms | 3805.2 |  | logs/local-612b/local__runs__slice-local-01.json | slices[18].read_ms |
| read_ms | 4619.7 |  | logs/local-612b/local__runs__slice-local-01.json | slices[19].read_ms |
| read_ms | 4655.7 |  | logs/local-612b/local__runs__slice-local-01.json | slices[20].read_ms |
| read_ms | 1838.2 |  | logs/local-612b/local__runs__slice-local-01.json | slices[21].read_ms |
| read_ms | 4180.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[22].read_ms |
| read_ms | 4105.4 |  | logs/local-612b/local__runs__slice-local-01.json | slices[23].read_ms |
| read_ms | 2442.6 |  | logs/local-612b/local__runs__slice-local-01.json | slices[24].read_ms |
| read_ms | 3277.1 |  | logs/local-612b/local__runs__slice-local-01.json | slices[25].read_ms |
| read_ms | 3156.2 |  | logs/local-612b/local__runs__slice-local-01.json | slices[26].read_ms |
| read_ms | 3963.7 |  | logs/local-612b/local__runs__slice-local-01.json | slices[27].read_ms |
| read_ms | 3242.9 |  | logs/local-612b/local__runs__slice-local-01.json | slices[28].read_ms |
| read_ms | 850.9 |  | logs/local-612b/local__runs__slice-local-01.json | slices[29].read_ms |
| read_ms | 3131.9 |  | logs/local-612b/local__runs__slice-local-01.json | slices[30].read_ms |
| read_ms | 3912.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[31].read_ms |
| read_ms | 5200.3 |  | logs/local-612b/local__runs__slice-local-01.json | slices[32].read_ms |
| read_ms | 4445.2 |  | logs/local-612b/local__runs__slice-local-01.json | slices[33].read_ms |
| read_ms | 5200.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[34].read_ms |
| read_ms | 4764.3 |  | logs/local-612b/local__runs__slice-local-01.json | slices[35].read_ms |
| read_ms | 4668.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[36].read_ms |
| read_ms | 2051.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[37].read_ms |
| read_ms | 2695.2 |  | logs/local-612b/local__runs__slice-local-01.json | slices[38].read_ms |
| read_ms | 3526.9 |  | logs/local-612b/local__runs__slice-local-01.json | slices[39].read_ms |
| read_ms | 3099.5 |  | logs/local-612b/local__runs__slice-local-01.json | slices[40].read_ms |
| read_ms | 2819.5 |  | logs/local-612b/local__runs__slice-local-01.json | slices[41].read_ms |
| read_ms | 291.0 |  | logs/local-612b/local__runs__slice-local-01.json | slices[42].read_ms |
| read_ms | 3358.7 |  | logs/local-612b/local__runs__slice-local-01.json | slices[43].read_ms |
| read_ms | 1417.6 |  | logs/local-612b/local__runs__slice-local-01.json | slices[44].read_ms |
| read_ms | 3319.4 |  | logs/local-612b/local__runs__slice-local-01.json | slices[45].read_ms |
| read_ms | 3117.3 |  | logs/local-612b/local__runs__slice-local-01.json | slices[46].read_ms |
| read_ms | 4079.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[47].read_ms |
| read_ms | 4252.2 |  | logs/local-612b/local__runs__slice-local-01.json | slices[48].read_ms |
| read_ms | 5774.0 |  | logs/local-612b/local__runs__slice-local-01.json | slices[49].read_ms |
| read_ms | 4761.4 |  | logs/local-612b/local__runs__slice-local-01.json | slices[50].read_ms |
| read_ms | 5613.0 |  | logs/local-612b/local__runs__slice-local-01.json | slices[51].read_ms |
| read_ms | 2630.6 |  | logs/local-612b/local__runs__slice-local-01.json | slices[52].read_ms |
| read_ms | 3699.9 |  | logs/local-612b/local__runs__slice-local-01.json | slices[53].read_ms |
| read_ms | 1816.7 |  | logs/local-612b/local__runs__slice-local-01.json | slices[54].read_ms |
| read_ms | 4834.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[55].read_ms |
| read_ms | 4329.0 |  | logs/local-612b/local__runs__slice-local-01.json | slices[56].read_ms |
| read_ms | 4753.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[57].read_ms |
| read_ms | 6338.6 |  | logs/local-612b/local__runs__slice-local-01.json | slices[58].read_ms |
| read_ms | 5067.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[59].read_ms |
| read_ms | 2176.5 |  | logs/local-612b/local__runs__slice-local-01.json | slices[60].read_ms |
| read_ms | 4303.5 |  | logs/local-612b/local__runs__slice-local-01.json | slices[61].read_ms |
| read_ms | 1307.5 |  | logs/local-612b/local__runs__slice-local-01.json | slices[62].read_ms |
| read_ms | 2813.0 |  | logs/local-612b/local__runs__slice-local-01.json | slices[63].read_ms |
| read_ms | 3655.6 |  | logs/local-612b/local__runs__slice-local-01.json | slices[64].read_ms |
| read_ms | 4746.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[65].read_ms |
| read_ms | 4660.0 |  | logs/local-612b/local__runs__slice-local-01.json | slices[66].read_ms |
| read_ms | 2315.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[67].read_ms |
| read_ms | 4600.6 |  | logs/local-612b/local__runs__slice-local-01.json | slices[68].read_ms |
| read_ms | 1327.9 |  | logs/local-612b/local__runs__slice-local-01.json | slices[69].read_ms |
| read_ms | 5504.0 |  | logs/local-612b/local__runs__slice-local-01.json | slices[70].read_ms |
| read_ms | 2834.4 |  | logs/local-612b/local__runs__slice-local-01.json | slices[71].read_ms |
| read_ms | 3363.8 |  | logs/local-612b/local__runs__slice-local-01.json | slices[72].read_ms |
| read_ms | 3503.5 |  | logs/local-612b/local__runs__slice-local-01.json | slices[73].read_ms |
| peak_inflight_bytes | 4966676480 |  | logs/local-612b/local__runs__slice-local-02.json | peak_inflight_bytes |
| wall_s | 40.2 |  | logs/local-612b/local__runs__slice-local-02.json | sweeps[0].wall_s |
| gib_per_s | 1.12 |  | logs/local-612b/local__runs__slice-local-02.json | sweeps[0].gib_per_s |

120 more rows are in `metrics.json`.

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

None recorded.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/RUN.md` | 4867 | `d79463f28afe394f` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 178 | `3b63d4a6a3c2cbe8` |
| `run/logs/local-612b/local__runs__slice-local-01.json` | 27877 | `b59585ada84656bc` |
| `run/logs/local-612b/local__runs__slice-local-01.log` | 967 | `5c23ea9d63be33af` |
| `run/logs/local-612b/local__runs__slice-local-02.json` | 36797 | `4c42cf5d6b450ba9` |
| `run/logs/local-612b/local__runs__slice-local-02.log` | 966 | `a0e221c689623ddb` |
| `run/logs/local-612b/local__runs__slice-local-03.json` | 32838 | `1ec853c40cc14134` |
| `run/logs/local-612b/local__runs__slice-local-03.log` | 964 | `21e6056676378157` |
| `run/logs/local-612b/local__runs__slice-local-04.json` | 32931 | `5975cca1ea447b52` |
| `run/logs/local-612b/local__runs__slice-local-04.log` | 965 | `206eb18a17037ac2` |
| `run/logs/local-612b/local__runs__slice-local-05.json` | 30966 | `cace58de80d54312` |
| `run/logs/local-612b/local__runs__slice-local-05.log` | 964 | `044068e938136f94` |
| `run/logs/local-612b/local__runs__slice-local-06.json` | 24655 | `0d15079520730907` |
| `run/logs/local-612b/local__runs__slice-local-06.log` | 964 | `2e61f0b796b4066a` |
| `run/logs/local-612b/local__runs__slice-local-07.json` | 36785 | `9008dbe59e8863a8` |
| `run/logs/local-612b/local__runs__slice-local-07.log` | 964 | `e6ea09e74771b658` |
| `run/logs/local-612b/local__runs__slice-local-08.json` | 35673 | `49d8b697e3f092d1` |
| `run/logs/local-612b/local__runs__slice-local-08.log` | 966 | `cb2c56b067b8526a` |
| `run/logs/local-612b/local__runs__slice-local-09.json` | 24247 | `74389269f167ec17` |
| `run/logs/local-612b/local__runs__slice-local-09.log` | 965 | `0086e6e4e1710d54` |
| `run/logs/local-612b/local__runs__slice-local-10.json` | 24699 | `9be18d3d3dc574ed` |
| `run/logs/local-612b/local__runs__slice-local-10.log` | 963 | `8104de3017d0c922` |
| `run/logs/local-612b/local__runs__slice-local-11.json` | 15961 | `d130d5381c6aebee` |
| `run/logs/local-612b/local__runs__slice-local-11.log` | 963 | `03c7238586248aba` |
| `run/logs/local-612b/local__runs__slice-local-12.json` | 15922 | `cf5dbc7ce1910cd2` |
| `run/logs/local-612b/local__runs__slice-local-12.log` | 963 | `e445afb90f6bdebd` |
| `run/logs/local-612b/local__runs__slice-local-13.json` | 21698 | `62015133cc1738d4` |
| `run/logs/local-612b/local__runs__slice-local-13.log` | 964 | `5d6594578d14dc64` |
| `run/logs/local-612b/local__runs__slice-local-14.json` | 19015 | `a84d846f123ca49a` |
| `run/logs/local-612b/local__runs__slice-local-14.log` | 963 | `51c2691143df7c49` |
| `run/logs/local-612b/local__runs__slice-local-15.json` | 19035 | `26a9a833e6a1b470` |
| `run/logs/local-612b/local__runs__slice-local-15.log` | 971 | `1cc7db84371219a2` |
| `run/logs/local-612b/local__runs__slice-local-16.json` | 18983 | `c967312b6f331ebc` |
| `run/logs/local-612b/local__runs__slice-local-16.log` | 963 | `8331c738fbe23b54` |
| `run/logs/local-612b/local__runs__slice-local-17.json` | 20929 | `2c4a157b14769bc5` |
| `run/logs/local-612b/local__runs__slice-local-17.log` | 960 | `5950d9aac9af2201` |
| `run/logs/local-612b/local__runs__slice-local-18.json` | 15970 | `6ea1c9c038714c21` |
| `run/logs/local-612b/local__runs__slice-local-18.log` | 958 | `751584e6a35cf76d` |
| `run/logs/local-612b/local__runs__slice-local-19.json` | 10210 | `b6d7293d1acaf477` |
| `run/logs/local-612b/local__runs__slice-local-19.log` | 956 | `72d5901133b35041` |
| `run/logs/local-612b/local__runs__slice-local-20.json` | 5440 | `7794affdf821d6cb` |
| `run/logs/local-612b/local__runs__slice-local-20.log` | 951 | `9820f07ed248479a` |
| `run/logs/local-612b/local__runs__slice-local-21.json` | 1147 | `9611c0151f0a9df9` |
| `run/logs/local-612b/local__runs__slice-local-21.log` | 949 | `aaf035189c59bcc0` |
| `run/logs/local-612b/local__runs__verify.log` | 497 | `fda0cdabfc11a736` |
| `run/logs/local-612b/logs__local-composite-create.log` | 211 | `41553e8bde78a549` |
| `run/results/summary.txt` | 286 | `1bc7759fca38faa0` |

## How to reproduce

docs/qa/real-run/w8-600b.md items 1-3

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-29_050000Z_ollama_df7b3cf`
