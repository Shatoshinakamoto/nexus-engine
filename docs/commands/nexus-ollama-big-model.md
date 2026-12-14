# `nexus-ollama slice-plan`, `slice-run`, `slice-fuse` and `--root`

Commands for models far larger than RAM (added 2026-11-29 for the 600B-class `.nxm` run). Feature page:
[`features/big-model-slicing.md`](../features/big-model-slicing.md). Run record:
[`qa/real-run/w8-600b.md`](../qa/real-run/w8-600b.md).

**Privileges:** none. Every command runs as a normal user. They read model files and write only to paths you give
(`--out`, `--report`, `--out-dir`), which must not exist yet.

## `slice-plan`

```
nexus-ollama slice-plan --model <PATH> [--max-slice-mib N] [--store DIR] [--component ID] [--root ALIAS=DIR ...] [--out FILE]
```

Reads the tensor index of a model and prints how it would be cut into forward-order slices: `head` (embeddings),
per layer a `core` slice (attention, norms, router, shared expert) and MoE `experts[a..b)` groups that hold the
gate, up and down weights of the same experts, then `tail` (output norm and head). Tensors larger than the cap are
cut on row (or expert) boundaries, so every piece stays decodable. Only headers are read.

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--model` | path | required | A single `.gguf`, the first shard of a split GGUF (`*-00001-of-0000N.gguf`; every sibling must exist and declare matching `split.no` / `split.count`), or a `.nxm` v2.1 composite whose component is a linked GGUF |
| `--max-slice-mib` | integer | `2048` | Slice cap in MiB; at least 1 MiB |
| `--store` | path | the `.nxm`'s folder | Composite store root (`.nxm` only) |
| `--component` | string | first GGUF `backbone` | Which component of a composite to plan |
| `--root` | `ALIAS=DIR` | none | Approved root for the composite's linked files (repeatable) |
| `--out` | path | none | Write the full plan JSON (refuses an existing file) |

Output: a JSON summary (architecture, shards, tensors, layers, total parameters and bytes, slice count, expert-group
slices, largest slice). Exit 0 on success, 1 on any refusal.

## `slice-run`

```
nexus-ollama slice-run --model <PATH> [--budget auto|MiB] [--auto-fraction F] [--workers N] [--sweeps N]
                       [--min-free-mib N] [--spot-elements N] [--max-slice-mib N] [--limit-slices N] [--pressure-wait-s N]
                       [--read-rate-mib N] [--slowdown-cooldown] [--read-volume-warn-gib N] [--hdd-single-reader]
                       [--auto-throttle] [--throttle-high-pct N] [--throttle-low-pct N]
                       [--resource-guard] [--min-free-ram-pct N] [--drive-health] [--drive-hot-c N]
                       [--store DIR] [--component ID] [--root ALIAS=DIR ...] [--out FILE]
```

Loads every slice into owned buffers with positional reads (not a memory map, so the measured private memory is
what the loader really holds), SHA-256s each slice, decodes weights, and checks that every value is finite. A byte
gate keeps the bytes in flight under the budget; before each admission the budget is re-derived from measured free
RAM (`min(budget, in-flight + free - min_free)`). When a slice does not fit and nothing else is in flight it is cut
in two and re-queued (**dynamic slicing**, recorded as a `re-slice` event). Slices are not split below 1 MiB: at that
size the worker waits up to `--pressure-wait-s` for memory (a `pressure-wait` event) and then fails the run rather
than over-allocating.

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--budget` | `auto` or MiB | `auto` | Fixed RAM budget, or a fraction of measured free RAM at start |
| `--auto-fraction` | float 0.01..=0.95 | `0.5` | Fraction used by `--budget auto` |
| `--workers` | integer 1..=64 | `4` | Concurrent slice loaders |
| `--sweeps` | integer 1..=16 | `2` | Passes over the whole model; 2 or more compare digests across passes (determinism). When digests disagree, each disagreeing range (at most 8) is re-read once after the sweeps by one reader through fresh handles and listed under `determinism_rechecks` with a verdict: `transient` (the re-read matches at least one sweep: the others read wrong, the file is fine; settles the 1-1 tie of a 2-sweep run), `changed` (the re-read matches no sweep), `unresolved` (re-read failed or stopped) or `skipped` (over the cap). The run still fails its check either way (DRV-16) |
| `--min-free-mib` | integer | `4096` | RAM to leave free; below it slices shrink at run time |
| `--spot-elements` | integer | `65536` | Elements decoded per tensor part; `0` decodes every weight |
| `--max-slice-mib` | integer | budget / (workers + 1) | Planned slice cap |
| `--limit-slices` | integer | none | Stop each sweep after N slices (quick checks; coverage is then judged on those N) |
| `--pressure-wait-s` | integer 0..=3600 | `30` | When a slice is already at its smallest useful size (1 MiB) and free RAM is below `--min-free-mib`, wait this long for memory before failing |
| `--read-rate-mib` | integer 1..=65536 | none (no cap) | Drive safeguard DRV-1: cap sustained reads at this many MiB/s (token bucket with one second of credit; each wait at most 30 s) |
| `--slowdown-cooldown` | switch | off | Drive safeguard DRV-2: when read speed stays under half of the best early 2-second window for two windows, pause reads 3 s (at most 20 times per run) |
| `--read-volume-warn-gib` | integer | none | Drive safeguard DRV-3: record a `volume-warning` event once the run has read this many GiB (never stops the run) |
| `--hdd-single-reader` | switch | off | Drive safeguard DRV-4: on a spinning disk (Linux sysfs and Windows seek-penalty detection; unknown on macOS) use one reader instead of `--workers` |
| `--auto-throttle` | switch | off | DRV-13: throttle long constant reads (slice-run) or writes (slice-fuse) to 80 % of the learned top speed, stepping toward 50 % while full-speed bursts show the drive tiring; the report gains a `throttle` object with a timeline. See [features/drive-safeguards.md](../features/drive-safeguards.md) |
| `--throttle-high-pct`, `--throttle-low-pct` | integer 10..=95, low <= high | 80, 50 | DRV-13 level range, percent of the learned top speed; out-of-range values are refused |
| `--drive-health` | switch | off | DRV-8: read the model drive's temperature every 30 s (Windows temperature property and NVMe health log, Linux hwmon) and pause 10 s at a time while it is at or above the limit (at most 120 pauses). The report gains `storage.drive_health` (limit, readings, highest, pauses, the first full reading). Never asks for administrator rights; refused readings show `not_permitted` |
| `--resource-guard`, `--min-free-ram-pct` | switch, integer 1..=50 | off, 10 | DRV-14: pause briefly while free (or reclaimable) RAM stays under the floor or the CPU stays over 95 % busy |
| `--resource-gpu` | switch | off | DRV-14/DIAG-2 (2026-12-12): also read GPU load and power every 5 s on a helper thread for the report (`resource.max_gpu_busy`, `max_gpu_power_w`, `gpu_source`, timeline `gpu_busy` / `gpu_power_w`). Driver counters only: no GPU device is created and no GPU work is submitted |
| `--max-gpu-pct` | integer 50..=100 | report only | DRV-14: with `--resource-guard --resource-gpu`, also pause while the busiest GPU stays over this percent for 3 fresh readings (about 15 s); needs `--resource-gpu` |
| `--drive-hot-c` | integer 30..=100 | drive's warning level - 5, else 70 | DRV-8 temperature limit in °C; out of range is refused |
| `--store`, `--component`, `--root` | | | As for `slice-plan` |
| `--out` | path | none | Write the full report JSON (every slice: digest, timings, RMS, worker, finish order) |
| `--metrics-out` | path | none | BENCH-4: also write the standard benchmark metrics file (`wall_s` and `read_gib_per_s` per sweep, `bytes_read`, `peak_ram_bytes`, `determinism_mismatched`, `determinism_transient` when ranges were re-read, drive cool-downs and wait); refuses an existing file. Written before the checks, so a failed run still has its numbers |

With any drive safeguard on, the report has a `storage` object: drive kind, bytes read, baseline and slowest window
speed, slow windows, cool-downs, time waited and the guard's events. None of these flags changes what is read, only
when; they are safe to combine with every other flag. The desktop's slice run (`POST /v1/nexus/tasks/slice-run`)
takes the same safeguards from the `storage_*` switches on Runtime › Safeguards, see
[features/drive-safeguards.md](../features/drive-safeguards.md).

Exit codes: 0 when the budget was never exceeded, every sweep covered every planned byte, no slice decoded a
non-finite value and every repeated slice hashed the same; 1 otherwise (`CWE-754`: a failed check is never exit 0).

## `slice-fuse`

```
nexus-ollama slice-fuse --a <PATH> --b <PATH> --out-dir <NEW DIR> [--method linear|slerp] [--t F]
                        [--out-type q8_0|q4_0|f16] [--workers N] [--chunk-elements N] [--limit-tensors N] [--report FILE]
                        [--resume] [--min-free-gib N] [--write-slowdown-pause] [--auto-throttle]
                        [--throttle-high-pct N] [--throttle-low-pct N]
```

Streams a weight merge of two same-architecture GGUF shard sets. Both must hold the same tensor names with the same
dimensions (refused as `architecture-mismatch` otherwise), with one exact exception: DeepSeek MLA `attn_kv_b` in A is
rebuilt from B's `attn_k_b` + `attn_v_b` when B was written by a newer llama.cpp converter (geometry checked; the
report counts these as `adapted_tensors`). Each tensor is decoded in row chunks from both parents,
merged in f64, re-quantized and written, so memory stays near `workers x chunk-elements x ~20 bytes` whatever the
model size. The output keeps A's shard layout and A's metadata verbatim, plus `nexus.fuse.method` and
`nexus.fuse.out_type`. Per tensor it measures cosine to each parent, between the parents, and between the f32 merge
and its re-quantized form.

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--a`, `--b` | path | required | Parents (single `.gguf` or first shard) |
| `--out-dir` | path | required | New directory; refused if it exists, files are created with `create_new` |
| `--method` | `linear` or `slerp` | `linear` | `(1-t)a + tb`, or mergekit-style SLERP per tensor (linear when `abs(cos) > 0.9995`) |
| `--t` | float 0..=1 | `0.5` | Weight toward B |
| `--out-type` | `q8_0`, `q4_0`, `f16` | `q8_0` | Type for matrices with rows divisible by 32; 1-D tensors stay F32, other matrices F16 |
| `--workers` | integer 1..=64 | `8` | Threads per chunk group |
| `--chunk-elements` | integer 4096..=64Mi | `4194304` | Elements per worker chunk |
| `--limit-tensors` | integer | none | Stop after N tensors; files are named `partial-*` so they are never taken for a model |
| `--report` | path | none | Full per-tensor report JSON |
| `--min-free-gib` | integer GiB, at most 65536 | off | DRV-7 free-space floor: before each shard, and every 4 GiB written, the output drive must hold what is still to be written plus N GiB; otherwise the fuse stops with `disk-floor: ...` (exit 1) and `--resume` continues after space is freed |
| `--auto-throttle` | switch | off | DRV-13: throttle long constant reads (slice-run) or writes (slice-fuse) to 80 % of the learned top speed, stepping toward 50 % while full-speed bursts show the drive tiring; the report gains a `throttle` object with a timeline. See [features/drive-safeguards.md](../features/drive-safeguards.md) |
| `--throttle-high-pct`, `--throttle-low-pct` | integer 10..=95, low <= high | 80, 50 | DRV-13 level range, percent of the learned top speed; out-of-range values are refused |
| `--write-slowdown-pause` | switch | off | DRV-7: when the write speed (time inside write calls only) falls under half its early speed twice in a row, pause writes 5 s; at most 20 pauses. Slowdowns are reported in `storage_write` either way once either DRV-7 flag is given |

With either DRV-7 flag the report gains a `storage_write` object: bytes written, seconds inside write calls,
baseline and slowest write speed, slow windows, pauses, free-space checks, the lowest free space seen and events
(`disk-floor`, `free-unknown`, `write-slowdown`, `write-cooldown`, `write-slowdown-persistent`). See
[features/drive-safeguards.md](../features/drive-safeguards.md).

## `drive-health`

```text
nexus-ollama drive-health <PATH>
```

DRV-8: prints, as JSON, the temperature, the drive's warning temperature and (NVMe) the health log of the drive holding
`PATH` (any file or folder): `critical_warning`, `temperature_c`, `available_spare_pct`, `percentage_used`,
`media_errors`, `data_read_bytes`. Each field is either a value or `{"status": "not_available" | "not_permitted",
"detail": ...}`. Runs as a normal user and never requests elevation (NIST AC-6): on Windows the volume is opened with
no read or write access (metadata queries only); on Linux only the hwmon sysfs file is read. It reads no file data,
writes nothing and sends nothing anywhere. No serial numbers or model names are printed. Exit code 0 (a missing reading
is not an error). Example: `nexus-ollama drive-health A:\nexus-tests` before a long 671B run.

## `gpu-read`

```text
nexus-ollama gpu-read
```

DRV-14/DIAG-2 (2026-12-12): prints one reading of GPU load and power as JSON: `busy` (busiest GPU, 0..1), `power_w`
(sum over GPUs that report it), `source` and `gpus`. Unknown values are `null`; exit code 0 either way. Sources: Linux
DRM sysfs (`gpu_busy_percent`, hwmon `power1_average`), `nvidia-smi` from its install path, and on Windows `typeperf`
on the "GPU Engine" 3D counters (the numbers Task Manager shows; Windows has no vendor-neutral power counter, so
`power_w` is `null` there unless `nvidia-smi` answers). Reads driver counters only: no GPU device or context is
created and nothing is submitted, so it cannot stall the display (GPU safety rules). Tools run by absolute path with
fixed arguments, no shell, a 5 s deadline and 64 KiB output cap; host names in tool output are discarded. Normal user.

## `drive-latency`

```text
nexus-ollama drive-latency [--block-mib N] [--stall-ms MS] [--max-gib N] [--compare PREV.json] [--out FILE] FILES...
```

DRV-16 follow-up (2026-12-12): reads FILES front to back in blocks with positional reads, timing and hashing (SHA-256)
every block. Read-only; a normal user. Use files larger than RAM or not read recently, so blocks come from the drive and
not the OS cache.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--block-mib` | 1..=64 | 8 | block size |
| `--stall-ms` | 10..=60000 | 1000 | a read taking at least this long is a stall; each stalled block is re-read once at once and compared (`reread_matches`) |
| `--max-gib` | 0..=1048576 | 0 (all) | stop after this many GiB; never more than 262,144 blocks |
| `--compare` | path | none | an earlier `--out` report (at most 256 MiB): blocks are matched by file name, offset and length; wrong blocks are split into `with_stall` and `without_stall` and a plain `reading` is given |
| `--out` | path | none | the full report (`nexus-drive-latency/1`: every block's time and digest) to a new file (refused if it exists) |

stdout: a summary (histogram `<1`, `<10`, `<100`, `<1000`, `<5000`, `>=5000` ms; p50, p99, max; up to 50 stalls; the
comparison). Files are named by file name only, never by path (CWE-200). Exit code 1 on a read error or any wrong
block in the comparison, else 0. Example: `nexus-ollama drive-latency --out A:\nexus-tests\p1.json A:\models\*.gguf`,
then the same with `--compare A:\nexus-tests\p1.json`.

## `mem-soak`

```text
nexus-ollama mem-soak [--gib N] [--workers N] [--minutes N] [--out FILE]
```

DRV-16 follow-up: each worker fills its own buffer with a seeded pattern and checks it word by word, then repeats with
a new seed, until the time is up. No drive is involved, so errors point at RAM, the memory controller or the CPU.
`--gib` 1..=1024 (default 8, split across workers), `--workers` 1..=64 (default 4), `--minutes` 1..=1440 (default 10),
`--out` a new file. Refused when the buffers would not fit in free RAM with 2 GiB headroom (the DRV-9 reading), so it
never tests the page file. Report `nexus-mem-soak/1`: bytes checked, passes, `errors_total`, up to 256 errors with
worker, pass, offset and the differing bits (`bits` 1 = a single-bit flip). Exit code 1 on any error. A user-mode check
of the memory this process gets; it does not replace MemTest86 or TestMem5. Evidence: `HistoryTest/runs/2026-12-12_184533Z_drive-safeguards_331c775`.

## `integrity-check`

```text
nexus-ollama integrity-check --ledger FILE [--max-age-days N] FILES...
```

DRV-10: checks model files against a local SHA-256 ledger and prints one JSON line per file
(`{"file": ..., "outcome": {"verdict": ...}}`). Read-only on the model files; the ledger is created when missing and
replaced atomically.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--ledger FILE` | path | required | the ledger (`{"schema": 1, "entries": [...]}`, at most 4,096 files, refused if over 4 MiB or damaged) |
| `--max-age-days N` | 0..=3650 | 7 | skip files checked within N days (`fresh`); 0 re-hashes every file |
| `FILES...` | paths | required | files to check; links resolve to their target, folders and devices are refused |

A new baseline (first check or after a rewrite) is read twice and saved only when both reads agree; if they differ, a third read decides (verdict `read_mismatch`), and three different digests save nothing and fail. So the first check of a file reads it two times (since 2026-12-07: a one-read baseline on the owner's PC was itself a wrong read). An entry recorded by an older build from one read can be removed from the ledger JSON to re-baseline the file.

Verdicts: `baseline` (first check), `fresh`, `unchanged`, `modified` (size or time changed: a rewrite, new baseline),
`changed` (same size and time, different bytes, confirmed by a second read: damaged on the drive; the baseline is kept
so it stays flagged), `read_mismatch` (one read differed, the second matched: suspect memory or the read path). Exit
code 1 when any file is `changed` or `read_mismatch`, else 0. Privileges: a normal user. Example before a 671B run:
`nexus-ollama integrity-check --ledger A:\nexus-tests\integrity-ledger.json A:\models\DeepSeek-V3\*.gguf`.

## `energy-measure`

```text
nexus-ollama energy-measure [--out FILE] [--tokens N] [--interval-ms MS] -- COMMAND [ARGS...]
```

DIAG-2/3: runs `COMMAND` directly (never through a shell, so no metacharacter injection, CWE-78) and measures the CPU
package energy it used through Linux RAPL. Prints a JSON report to stderr (the command keeps stdout) and exits with an
error when the command fails, so scripts notice.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--out FILE` | path | none | also write the report to `FILE`; the file must not exist (never overwritten, CWE-73) |
| `--tokens N` | integer | none | tokens the command generated; adds `tokens` and `joules_per_token` |
| `--interval-ms MS` | 100..=60000 | 1000 | how often the counter is read; it must be read before it wraps (minutes at full load) |
| `COMMAND ARGS...` | | required | what to measure, after `--` |

Report fields: `schema` (1), `sensor` (`linux-rapl` or `none`), `zones` (e.g. `package-0`), `energy_j` (a number or
`{"status": "not_available" | "not_permitted", "detail": ...}`), `wall_s`, `avg_power_w`, `exit_code`, and with
`--tokens`, `tokens` and `joules_per_token`. Privileges: a normal user; no elevation is ever requested (NIST AC-6).
On Linux 5.10+ RAPL is root-only, so expect `not_permitted` unless the benchmark itself already runs as root; do not
loosen the counter's permissions (CVE-2020-8694 side channel). Windows and macOS: `not_available`.

Examples:

```text
nexus-ollama energy-measure -- ./target/release/serve_bench --requests 50
nexus-ollama energy-measure --tokens 512 --out HistoryTest/runs/<run>/results/energy.json -- nexus-ollama bench model.nexus
```

## `--root ALIAS=DIR` on `composite-create`, `composite-add`, `composite-verify`

Registers an approved root so `linked-file` and `linked-file-set` components can be created and verified from the
CLI. Before this flag the CLI never registered a root, so every linked component was refused ("unregistered root_alias")
and a composite could not reference a 400 GB model without copying it. Aliases must be lowercase letters, digits,
`.`, `_` or `-` (at most 64); directories are canonicalised; linked paths resolve only inside them and symlink escapes
are refused (`UNX-SEC-02`, `CWE-22`). Pass the same roots to `composite-verify` that were used to create it.

## Examples

```
# plan a 9-shard model with 2 GiB slices
nexus-ollama slice-plan --model A:\nexus-600b\sources\m\Q4_K_M\M-Q4_K_M-00001-of-00009.gguf --max-slice-mib 2048

# wrap it as a linked .nxm (no copy), verify every byte, then load it sliced
nexus-ollama composite-create -o A:\nexus-600b\m.nxm --uuid <uuid> --components comps.json --store A:\nexus-600b\store --root src=A:\nexus-600b\sources\m
nexus-ollama composite-verify A:\nexus-600b\m.nxm --store A:\nexus-600b\store --root src=A:\nexus-600b\sources\m
nexus-ollama slice-run --model A:\nexus-600b\m.nxm --store A:\nexus-600b\store --root src=A:\nexus-600b\sources\m --budget 32768 --workers 8 --sweeps 2 --out run.json

# SLERP two same-architecture models into Q4_0
nexus-ollama slice-fuse --a a-00001-of-00009.gguf --b b-00001-of-00009.gguf --out-dir fused --method slerp --t 0.5 --out-type q4_0 --workers 12
```

Security notes: none of these flags weakens a control. `--budget` far above free RAM is still bounded at run time
by `--min-free-mib`; `--min-free-mib 0` lets the loader use all free RAM, which can make the PC page heavily.
