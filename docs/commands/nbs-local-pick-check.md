# `nbs_local_pick_check.sh`: smallest installed model that meets a minimum score (NBS-47)

`scripts/real/nbs_local_pick_check.sh` checks `nexus-bench host pick` (see [nexus-bench](nexus-bench.md), "Local pick")
with the built binary. It makes three weight files of 1,000 bytes, 300 KiB and 600 KiB, signs 100-item GSM8K results
for them with a throwaway key, and expects:

1. the smallest file whose own newest result reaches `--min` is named, with its content id, size and result;
2. a better result signed by another key does not help; an old result, a run on other hardware and a newer bad run
   refuse the model; `--confident` needs the lower end of the 95 % interval to reach the floor;
3. links, folders and other file types in the models folder are not candidates, and a file renamed to a better model's
   name keeps its own content id, so the name wins nothing;
4. a bad candidates file, a bad key, `nan` and an unknown benchmark stop the command (exit 1).

The content ids it compares against come from `nexus-share cid`, so the test also shows that both tools hash a
multi-chunk file to the same id.

| Variable | Required | Meaning |
|---|---|---|
| `NEXUS_BENCH_BIN` | no | built `nexus-bench`; built with cargo when unset |
| `NEXUS_SHARE_BIN` | no | built `nexus-share`; built with cargo when unset |
| `NBS_REAL_DIR` | no | a folder with `rec/` (real signed results, including `gsm8k.json`) and `models/` (the real weight file). The real model must then be picked at its real score and refused one point above |

Privileges: an ordinary user. No network, no GPU. Everything is written to a temporary owner-only folder that is removed
on exit; the keys are throwaway. With `NBS_REAL_DIR` the weight file is read once to hash it (a 0.5 GB file takes about
3 seconds). Exit code 0 and a last line `PASS: nbs_local_pick_check`: pass; anything else: the Python assertion names
the failed check.

```bash
bash scripts/real/nbs_local_pick_check.sh
NEXUS_BENCH_BIN=target/debug/nexus-bench NEXUS_SHARE_BIN=target/debug/nexus-share \
  bash scripts/real/nbs_local_pick_check.sh
NBS_REAL_DIR=/path/to/real-run bash scripts/real/nbs_local_pick_check.sh
```

Test evidence: [`2026-12-22_103103Z_bench_c570d5e`](../../HistoryTest/runs/2026-12-22_103103Z_bench_c570d5e/RUN.md)
(pass, with the real Qwen2.5-0.5B Q4_K_M file: picked at 0.51, refused at 0.52).
