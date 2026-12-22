# `nbs_hardware_export_check.sh`: scores per model and hardware class (NBS-55)

`scripts/real/nbs_hardware_export_check.sh` checks `nexus-bench host export` and `host export-check` (see
[nexus-bench](nexus-bench.md), "Scores per hardware class") with the built binary. Nine throwaway nodes sign
results for two models on three hardware classes, four of them sign host cards, and the script expects:

1. the plain export is the file worked out by hand in the script: per class the middle host's value (of two the
   worse, also for a word error rate, where the larger value is the worse one), the slower of the hosts that signed
   usage facts, one voice per key (a newer run of 70 % beats the same key's older 95 %), and nothing from a run that
   is 51 days old, dated tomorrow, made on another version of the benchmark, or made on four items only;
2. that file equals `crates/nexus-bench/tests/data/hardware-export-v1.json` byte for byte, and the reference
   reader accepts it. Keys and record ids never enter the file, so fresh keys give the same bytes on every run;
3. the same records given one by one in the opposite order give the same bytes;
4. `--cards-only` counts a run only when a live card of its signer lists it: the key whose card hides its newer
   run, the key with an expired card and the keys without a card give nothing;
5. `--admitted` counts only the listed keys, also when one is typed in upper case;
6. `--max-age-days 60` lets the 51-day-old run in as a third class; `--min-items 4` lets the four-item run in and
   the row then says that its smallest run has 4 items; `--min-items 101` leaves nothing;
7. an existing output file is kept, bad flags (`--max-age-days 0` and `3651`, `--min-items 0`, a broken key list, a
   bad time) stop the command before anything is written, and a record changed after signing is skipped and gives
   an empty, valid file;
8. the reference reader refuses an export with an unknown field, a card count above the host count, a value
   outside its worst-to-best range, a scale value above 1000, another format name and models out of order.

| Variable | Required | Meaning |
|---|---|---|
| `NEXUS_BENCH_BIN` | no | built `nexus-bench`; built with cargo when unset |
| `CARGO_TARGET_DIR` | no | where cargo puts the build when `NEXUS_BENCH_BIN` is unset (default `target`) |
| `NBS_WRITE_HARDWARE_VECTOR` | no | `1` writes the plain export over the committed example file before comparing. Only after an intended change to the format or the rule; review the diff before committing it, and tell the readers of the format first |

The script takes no flags. Privileges: an ordinary user. No network, no GPU, no model. Everything is written to a
temporary owner-only folder that is removed on exit; the keys are throwaway. It runs for a few seconds. Exit code 0
and a last line `PASS: nbs_hardware_export_check`: pass; anything else: the Python assertion names the failed check.

```bash
bash scripts/real/nbs_hardware_export_check.sh
NEXUS_BENCH_BIN=target/debug/nexus-bench bash scripts/real/nbs_hardware_export_check.sh
CARGO_TARGET_DIR=/tmp/nbs-target bash scripts/real/nbs_hardware_export_check.sh
```

Security: the check proves on the real binary that one key is one voice and its newest run decides (CWE-345), that
old and future-dated runs fade out (CWE-613), that the caller's admitted list and the card rule narrow who counts,
that a changed record or a changed export is refused (CWE-347, CWE-20), and that an existing file is never replaced.

Test evidence: [`2026-12-22_124503Z_bench_d1ccc43`](../../HistoryTest/runs/2026-12-22_124503Z_bench_d1ccc43/RUN.md) (pass).
