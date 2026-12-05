# 2026-11-28_131527Z_w2-roundtrip_2b59392 - W2 real-model conversion round trips, load-and-run, tamper and hostile files

- **Category:** token-speed
- **Date (UTC):** 2026-11-28T13:15:27Z
- **Machine:** cloud container
- **Commit / branch:** 2b593928d8552c15cc2b54c3ee4a73b4632256a1 / not recorded
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-28_131527Z_w2-roundtrip_2b59392](../../runs/2026-11-28_131527Z_w2-roundtrip_2b59392/RUN.md)
- **Entry made:** 2026-12-02T06:29:40Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 28.2 s.

## What was measured and why

Real SmolLM2 and tiny-llama models converted GGUF/safetensors/.nexus/.nxm/composite and each output loaded and run; tampered and hostile files

## Setup

tests/fixtures/w2/real_run_w2.py with release binaries; known failures carry RRB ids

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v880 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
python3 -I tests/fixtures/w2/real_run_w2.py --out /tmp/w2run-final --profile release
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ttft_ms | 7.07 |  | logs/output.log | [FAIL   ] R6-flip-weights load of tampered file: rc=0 leak=False msg='[nexus-runtime] prompt_tokens=2 generated_tokens=4 ttft_ms=7.07 tok/s=276.56 active_ratio=1.000 kv_b' |
| tok_per_s | 276.6 |  | logs/output.log | [FAIL   ] R6-flip-weights load of tampered file: rc=0 leak=False msg='[nexus-runtime] prompt_tokens=2 generated_tokens=4 ttft_ms=7.07 tok/s=276.56 active_ratio=1.000 kv_b' |
| ttft_ms | 6.63 |  | logs/output.log | [FAIL   ] R6-append-garbage load of tampered file: rc=0 leak=False msg='[nexus-runtime] prompt_tokens=2 generated_tokens=4 ttft_ms=6.63 tok/s=277.80 active_ratio=1.000 kv_b' |
| tok_per_s | 277.8 |  | logs/output.log | [FAIL   ] R6-append-garbage load of tampered file: rc=0 leak=False msg='[nexus-runtime] prompt_tokens=2 generated_tokens=4 ttft_ms=6.63 tok/s=277.80 active_ratio=1.000 kv_b' |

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
| `run/NOTES.md` | 258 | `9c570cab11f38368` |
| `run/RUN.md` | 1575 | `d7f8a451e96e7adb` |
| `run/command.txt` | 148 | `fe3df82cfe25668f` |
| `run/environment.md` | 201 | `2cadad4156121679` |
| `run/logs/output.log` | 5626 | `475a2358fcbb7801` |
| `run/results/summary.txt` | 293 | `35ad9c2433dabe35` |

## How to reproduce

python3 -I tests/fixtures/w2/real_run_w2.py --out /tmp/w2run --profile release

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-28_131527Z_w2-roundtrip_2b59392`
