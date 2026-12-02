# 2026-11-30_040000Z_ollama_df7b3cf - Size ladder run 2 on a quiet PC (6.9B-20.9B, LM Studio and Ollama)

- **Category:** disk-throughput
- **Date (UTC):** 2026-11-30T04:00:00Z
- **Machine:** user PC (Windows)
- **Commit / branch:** df7b3cfc809aec573cabd68327f4fe3856cd2b3d / claude/project-thread-j2yktk
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-30_040000Z_ollama_df7b3cf](../../runs/2026-11-30_040000Z_ollama_df7b3cf/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

24/24 steps exit 0; loads 0.56-1.12 GiB/s full decode, 1.0-2.7 GiB/s sample decode; decode ~0.3 G values/s per worker; budget-shrink recorded on every pressure run

passed not counted, failed not counted, skipped not counted.

## What was measured and why

Six local models: linked .nxm create/verify, full-decode sliced load (2 sweeps), pressure run with budget-shrink events.

## Setup

bench_sizes2.py (native step removed), binary at commit df7b3cfc

The run was made elsewhere; its raw logs were copied in afterwards.

Collected from `A:\nexus-600b\bench2 (owner PC)` on 2026-11-30T03:54:07Z.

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
| read_throughput | 1.12 | GiB/s | RUN.md | 24/24 steps exit 0; loads 0.56-1.12 GiB/s full decode, 1.0-2.7 GiB/s sample decode; decode ~0.3 G values/s per worker; budget-shrink recorded on every pressure run |
| read_throughput | 2.7 | GiB/s | RUN.md | 24/24 steps exit 0; loads 0.56-1.12 GiB/s full decode, 1.0-2.7 GiB/s sample decode; decode ~0.3 G values/s per worker; budget-shrink recorded on every pressure run |
| peak_inflight_bytes | 1472894976 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | peak_inflight_bytes |
| wall_s | 7.72 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | sweeps[0].wall_s |
| gib_per_s | 0.564 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | sweeps[0].gib_per_s |
| wall_s | 6.71 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | sweeps[1].wall_s |
| gib_per_s | 0.649 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | sweeps[1].gib_per_s |
| read_ms | 1127.7 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[0].read_ms |
| read_ms | 1097.9 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[1].read_ms |
| read_ms | 1077.5 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[2].read_ms |
| read_ms | 1346.2 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[3].read_ms |
| read_ms | 1264.7 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[4].read_ms |
| read_ms | 1296.1 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[5].read_ms |
| read_ms | 1376.1 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[6].read_ms |
| read_ms | 385.9 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[7].read_ms |
| read_ms | 306.8 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[8].read_ms |
| read_ms | 847.2 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[9].read_ms |
| read_ms | 937.3 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[10].read_ms |
| read_ms | 784.4 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[11].read_ms |
| read_ms | 661.4 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[12].read_ms |
| read_ms | 963.2 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[13].read_ms |
| read_ms | 751.6 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[14].read_ms |
| read_ms | 898.5 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[15].read_ms |
| read_ms | 452.8 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[16].read_ms |
| read_ms | 716.4 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[17].read_ms |
| read_ms | 722.6 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[18].read_ms |
| read_ms | 964.9 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[19].read_ms |
| read_ms | 807.8 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[20].read_ms |
| read_ms | 757.4 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[21].read_ms |
| read_ms | 702.8 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[22].read_ms |
| read_ms | 988.4 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[23].read_ms |
| read_ms | 727.0 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[24].read_ms |
| read_ms | 1137.6 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[25].read_ms |
| read_ms | 1197.6 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[26].read_ms |
| read_ms | 1140.8 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[27].read_ms |
| read_ms | 1093.1 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[28].read_ms |
| read_ms | 573.6 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[29].read_ms |
| read_ms | 720.9 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[30].read_ms |
| read_ms | 708.9 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[31].read_ms |
| read_ms | 816.2 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[32].read_ms |
| read_ms | 960.5 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[33].read_ms |
| read_ms | 1007.7 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[34].read_ms |
| read_ms | 1018.4 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[35].read_ms |
| read_ms | 1028.9 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[36].read_ms |
| read_ms | 167.5 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[37].read_ms |
| read_ms | 248.0 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[38].read_ms |
| read_ms | 519.8 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[39].read_ms |
| read_ms | 417.9 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[40].read_ms |
| read_ms | 612.3 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[41].read_ms |
| read_ms | 513.1 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[42].read_ms |
| read_ms | 715.8 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[43].read_ms |
| read_ms | 817.8 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[44].read_ms |
| read_ms | 373.1 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[45].read_ms |
| read_ms | 828.5 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[46].read_ms |
| read_ms | 835.1 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[47].read_ms |
| read_ms | 525.2 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[48].read_ms |
| read_ms | 570.1 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[49].read_ms |
| read_ms | 579.6 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[50].read_ms |
| read_ms | 551.9 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[51].read_ms |
| read_ms | 645.1 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[52].read_ms |
| read_ms | 825.4 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[53].read_ms |
| read_ms | 712.5 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[54].read_ms |
| read_ms | 675.6 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[55].read_ms |
| read_ms | 780.7 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[56].read_ms |
| read_ms | 620.8 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[57].read_ms |
| read_ms | 777.3 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[58].read_ms |
| read_ms | 307.4 |  | logs/size-ladder-2/bench2__m19__slice-auto.json | slices[59].read_ms |
| peak_inflight_bytes | 894420992 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | peak_inflight_bytes |
| wall_s | 4.34 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | sweeps[0].wall_s |
| gib_per_s | 1 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | sweeps[0].gib_per_s |
| read_ms | 239.9 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | slices[0].read_ms |
| read_ms | 697.2 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | slices[1].read_ms |
| read_ms | 699.1 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | slices[2].read_ms |
| read_ms | 339.9 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | slices[3].read_ms |
| read_ms | 725.5 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | slices[4].read_ms |
| read_ms | 410.1 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | slices[5].read_ms |
| read_ms | 417.4 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | slices[6].read_ms |
| read_ms | 442.1 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | slices[7].read_ms |
| read_ms | 531.5 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | slices[8].read_ms |
| read_ms | 244.1 |  | logs/size-ladder-2/bench2__m19__slice-pressure.json | slices[9].read_ms |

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
| `run/RUN.md` | 6171 | `c88b3c7d27cf6d99` |
| `run/command.txt` | 49 | `1badc5085d381f42` |
| `run/environment.md` | 178 | `4dad33eb9860c39c` |
| `run/logs/size-ladder-2/bench2__m19-convert-linked-create.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m19-convert-linked-create.out` | 178 | `121df3b138f847c3` |
| `run/logs/size-ladder-2/bench2__m19-convert-linked-verify.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m19-convert-linked-verify.out` | 448 | `d71f8e3706f678f3` |
| `run/logs/size-ladder-2/bench2__m19-slice-auto-fulldecode.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m19-slice-auto-fulldecode.out` | 1159 | `7d7461dd52d40852` |
| `run/logs/size-ladder-2/bench2__m19-slice-pressure.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m19-slice-pressure.out` | 1137 | `11b8be8cc6608432` |
| `run/logs/size-ladder-2/bench2__m19__slice-auto.json` | 22935 | `95ee7b26b347de53` |
| `run/logs/size-ladder-2/bench2__m19__slice-pressure.json` | 11781 | `c2be5e6bd119b04e` |
| `run/logs/size-ladder-2/bench2__m54-convert-linked-create.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m54-convert-linked-create.out` | 178 | `d3909b76cc3e6037` |
| `run/logs/size-ladder-2/bench2__m54-convert-linked-verify.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m54-convert-linked-verify.out` | 448 | `791d98d7fcd3fa20` |
| `run/logs/size-ladder-2/bench2__m54-slice-auto-fulldecode.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m54-slice-auto-fulldecode.out` | 1164 | `ab9eb3aa6db7b41b` |
| `run/logs/size-ladder-2/bench2__m54-slice-pressure.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m54-slice-pressure.out` | 1127 | `cdf2cc219c741e8b` |
| `run/logs/size-ladder-2/bench2__m54__slice-auto.json` | 37696 | `08b93d5f58f761d7` |
| `run/logs/size-ladder-2/bench2__m54__slice-pressure.json` | 19201 | `64609de3ddb9e013` |
| `run/logs/size-ladder-2/bench2__m59-convert-linked-create.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m59-convert-linked-create.out` | 178 | `3476dbeb2e41dbbe` |
| `run/logs/size-ladder-2/bench2__m59-convert-linked-verify.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m59-convert-linked-verify.out` | 448 | `2b171959f8f9c5df` |
| `run/logs/size-ladder-2/bench2__m59-slice-auto-fulldecode.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m59-slice-auto-fulldecode.out` | 1164 | `cc3152f36a6df04e` |
| `run/logs/size-ladder-2/bench2__m59-slice-pressure.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m59-slice-pressure.out` | 1140 | `f088eae3d25e1271` |
| `run/logs/size-ladder-2/bench2__m59__slice-auto.json` | 37475 | `4a4281ebd70ff162` |
| `run/logs/size-ladder-2/bench2__m59__slice-pressure.json` | 18984 | `e4d3ae697632a572` |
| `run/logs/size-ladder-2/bench2__m67-convert-linked-create.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m67-convert-linked-create.out` | 178 | `11c87f47ff4adabf` |
| `run/logs/size-ladder-2/bench2__m67-convert-linked-verify.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m67-convert-linked-verify.out` | 448 | `21e27f7e7775a154` |
| `run/logs/size-ladder-2/bench2__m67-slice-auto-fulldecode.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m67-slice-auto-fulldecode.out` | 1156 | `0fd49e51a797aff0` |
| `run/logs/size-ladder-2/bench2__m67-slice-pressure.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m67-slice-pressure.out` | 1135 | `e777b9a7d1097032` |
| `run/logs/size-ladder-2/bench2__m67__slice-auto.json` | 61321 | `c242c1f56ab6aba4` |
| `run/logs/size-ladder-2/bench2__m67__slice-pressure.json` | 30832 | `a4618afc1162afb5` |
| `run/logs/size-ladder-2/bench2__m72-convert-linked-create.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m72-convert-linked-create.out` | 178 | `3d586d570ad43e60` |
| `run/logs/size-ladder-2/bench2__m72-convert-linked-verify.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m72-convert-linked-verify.out` | 448 | `d83efd36f95de99f` |
| `run/logs/size-ladder-2/bench2__m72-slice-auto-fulldecode.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m72-slice-auto-fulldecode.out` | 1161 | `c28baab5e0ad9988` |
| `run/logs/size-ladder-2/bench2__m72-slice-pressure.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m72-slice-pressure.out` | 1125 | `f1ee856374e04b1b` |
| `run/logs/size-ladder-2/bench2__m72__slice-auto.json` | 31834 | `29e6d73253602403` |
| `run/logs/size-ladder-2/bench2__m72__slice-pressure.json` | 16114 | `04ece767c290ff39` |
| `run/logs/size-ladder-2/bench2__m73-convert-linked-create.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m73-convert-linked-create.out` | 178 | `c435968d29b3cbc1` |
| `run/logs/size-ladder-2/bench2__m73-convert-linked-verify.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m73-convert-linked-verify.out` | 448 | `4ccaaa254642fd0c` |
| `run/logs/size-ladder-2/bench2__m73-slice-auto-fulldecode.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m73-slice-auto-fulldecode.out` | 1162 | `78bfb10fe30969de` |
| `run/logs/size-ladder-2/bench2__m73-slice-pressure.err` | 0 | `e3b0c44298fc1c14` |
| `run/logs/size-ladder-2/bench2__m73-slice-pressure.out` | 1139 | `bcc9c153d2430328` |
| `run/logs/size-ladder-2/bench2__m73__slice-auto.json` | 37597 | `3c7b84803e18969c` |
| `run/logs/size-ladder-2/bench2__m73__slice-pressure.json` | 19017 | `d0cf9129badf63e1` |
| `run/logs/size-ladder-2/bench2__results.jsonl` | 2862 | `bf2fe63ebafe9db7` |
| `run/results/summary.txt` | 285 | `1ed0cb630c201fe0` |

## How to reproduce

docs/qa/real-run/w8-600b.md section 6

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_040000Z_ollama_df7b3cf`
