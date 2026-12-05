# 2026-12-01_022832Z_runtime_12d05b9 - NNS-6 .nxn profile on Qwen2.5 0.5B (real model, CLI)

- **Category:** quality-speed
- **Date (UTC):** 2026-12-01T02:28:32Z
- **Machine:** cloud container
- **Commit / branch:** 12d05b9fd710e3f05f7892c322c8eb0312f9356f / claude/project-thread-d4u7oq
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-12-01_022832Z_runtime_12d05b9](../../runs/2026-12-01_022832Z_runtime_12d05b9/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 81.3 s.

## What was measured and why

nexus-runtime nxn profile writes a signed profile for Qwen2.5 0.5B Q8_0; nxn inspect verifies it; a one-byte tamper, a different model and an untrusted key are refused

## Setup

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v1045 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18
- **model:** Qwen2.5-0.5B-Instruct Q8_0 GGUF (sha256 ca59ca7f...) compiled --policy q8_0 (.nexus sha256 85ff72bc...)
- **other:** Qwen3-Embedding-0.6B Q8_0 compiled --policy q8_0
- Environment variable set (name only, value never recorded): `NXN_TEST_KEY`

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
bash /tmp/claude-0/-home-user/e43670bc-39d4-5fd0-b6b2-f6ec5b83b849/scratchpad/nxnrun/nxn_real.sh /tmp/claude-0/-home-user/e43670bc-39d4-5fd0-b6b2-f6ec5b83b849/scratchpad/nxnrun /home/user/nnsmodels/qwen05-q8.nexus /home/user/nnsmodels/qwen3-embedding.nexus
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ms_per_token | 74.1 |  | artifacts/nxnrun/profile.json | report.measured[0].ms_per_token |
| ms_per_token | 89.1 |  | artifacts/nxnrun/profile.json | report.measured[1].ms_per_token |
| ms_per_token | 69.6 |  | artifacts/nxnrun/profile.json | report.measured[2].ms_per_token |
| ms_per_token | 63.9 |  | artifacts/nxnrun/profile.json | report.measured[3].ms_per_token |
| ms_per_token | 63.2 |  | artifacts/nxnrun/profile.json | report.measured[4].ms_per_token |
| ms_per_token | 61.6 |  | artifacts/nxnrun/profile.json | report.measured[5].ms_per_token |
| ms_per_token | 62.7 |  | artifacts/nxnrun/profile.json | report.measured[6].ms_per_token |
| ms_per_token | 66.1 |  | artifacts/nxnrun/profile.json | report.measured[7].ms_per_token |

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
| `run/RUN.md` | 1900 | `956f1aa1c86edc0d` |
| `run/artifacts/nxnrun/inspect.json` | 3541 | `3d01bba0a6a2358b` |
| `run/artifacts/nxnrun/nxn_real.sh` | 1292 | `e9517c4a27fe6ac1` |
| `run/artifacts/nxnrun/profile.json` | 4581 | `a07eacc88fbb746b` |
| `run/artifacts/nxnrun/qwen05.nxn` | 736 | `12227367f6c7c91d` |
| `run/artifacts/nxnrun/r.json` | 65 | `c2a08e2814c2592a` |
| `run/artifacts/nxnrun/tampered.nxn` | 736 | `3396fe43f80009ca` |
| `run/command.txt` | 320 | `52aaec9daab6bf9d` |
| `run/environment.md` | 453 | `303ecad3aaec4069` |
| `run/logs/output.log` | 8529 | `69a42591914226c0` |
| `run/results/summary.txt` | 288 | `268627366aac13fc` |

## How to reproduce

Check out commit `12d05b9fd710` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-12-01_022832Z_runtime_12d05b9`
