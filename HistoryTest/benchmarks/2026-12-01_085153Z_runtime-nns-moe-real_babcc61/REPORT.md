# 2026-12-01_085153Z_runtime-nns-moe-real_babcc61 - NNS-3: expert mass over 1,024 tokens of WikiText-2 test, Granite 4.0 H Tiny (Q8_0)

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T08:51:53Z
- **Machine:** cloud container
- **Commit / branch:** babcc61d / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_085153Z_runtime-nns-moe-real_babcc61](../../runs/2026-12-01_085153Z_runtime-nns-moe-real_babcc61/RUN.md)
- **Entry made:** 2026-12-02T06:22:43Z by `scripts/bench_archive.py backfill`

## Summary in plain words

off 7.138 ppl, 304 ms/token, 9.4 % experts; mass 0.95: 7.159 (+0.3 %), 304 ms, 9.2 %; 0.9: 7.164 (+0.4 %), 290 ms (-5 %), 8.2 %; 0.8: 7.325 (+2.6 %), 267 ms (-12 %), 6.7 %; 0.7: 7.305 (+2.3 %), 258 ms (-15 %), 5.4 %.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## What was measured and why

Whether the expert-mass quality cost seen on the 199-token passage holds on a longer held-out text.

## Setup

Granite 4.0 H Tiny Q8_0 .nexus (same as earlier runs). Text: scripts/real/fetch_wikitext_eval.py output (WikiText-2 raw test split, CC BY-SA 4.0; SHA-256 477569f249f28ed3da949792e7e38e0bf627541ec8ed8e186d9061bc33db37ef; not archived), first 1,024 tokens. NEXUS_NNS_MOE_ROWS=mass (off and mass rows only). 4 vCPU cloud. Commit babcc61d.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v1045 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
bash -c echo 'archived from a completed run; see logs/ and results/'
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 304 | ms/token | RUN.md | off 7.138 ppl, 304 ms/token, 9.4 % experts; mass 0.95: 7.159 (+0.3 %), 304 ms, 9.2 %; 0.9: 7.164 (+0.4 %), 290 ms (-5 %), 8.2 %; 0.8: 7.325 (+2.6 %), 267 ms (-12 %), 6.7 %; 0.7: 7.305 (+2.3 %), 258 ms |
| ms_per_token | 303.8 | ms/token | logs/moe3.log | off: ppl 7.138  303.8 ms/token  copies 0 MiB |
| ms_per_token | 289.5 | ms/token | logs/moe3.log | mass=0.9: ppl 7.164  289.5 ms/token  experts run 8.2 % |
| ms_per_token | 267 | ms/token | logs/moe3.log | mass=0.8: ppl 7.325  267.0 ms/token  experts run 6.7 % |
| ms_per_token | 258.2 | ms/token | logs/moe3.log | mass=0.7: ppl 7.305  258.2 ms/token  experts run 5.4 % |
| ms_per_token | 303.8 |  | results/moe3.json | rows[0].ms_per_token |
| ms_per_token | 303.8 |  | results/moe3.json | rows[1].ms_per_token |
| ms_per_token | 289.5 |  | results/moe3.json | rows[2].ms_per_token |
| ms_per_token | 267.0 |  | results/moe3.json | rows[3].ms_per_token |
| ms_per_token | 258.2 |  | results/moe3.json | rows[4].ms_per_token |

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
| `run/RUN.md` | 2223 | `e379521d5ac44fcc` |
| `run/command.txt` | 132 | `44f561ea3e553e42` |
| `run/environment.md` | 210 | `415ebcdf4d4678a6` |
| `run/logs/moe3.log` | 1299 | `c99578c588cf0eb5` |
| `run/logs/output.log` | 54 | `1150521aa7239a0b` |
| `run/results/moe3.json` | 651 | `2c1b8c96c6aee837` |
| `run/results/summary.txt` | 268 | `903e1fd5e1b4e610` |

## How to reproduce

python -I scripts/real/fetch_wikitext_eval.py wt2test.txt; NEXUS_NNS_MOE_MODEL=<model> NEXUS_NNS_EVAL_FILE=wt2test.txt NEXUS_NNS_EVAL_TOKENS=1024 NEXUS_NNS_MOE_ROWS=mass cargo test --release -p nexus-runtime --test nns_moe real_moe -- --nocapture

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_085153Z_runtime-nns-moe-real_babcc61`
