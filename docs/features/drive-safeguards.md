# Drive safeguards for sliced and larger-than-RAM models

## 1. Overview: the problem, and why it is a big one

NEXUS runs models far larger than RAM (the 603B grown MoE, the 671B DeepSeek runs) by reading their weights from
disk in slices, again and again: every sweep of a slice run, and every token when the native runtime memory-maps a
model that does not fit. The owner noticed that this makes hard drives and NVMe drives slower and less effective
over time. The project's own measurements on the owner's PC (2026-11-29 to 2026-12-01) agree that disk behaviour,
not compute, now limits the largest models, and that the drive gets worse the longer it is driven this way:

| What was measured | Where |
|---|---|
| 671B prefill read the NVMe at about 0.9 GB/s with CPU at 6 to 8 % of 24 cores; the drive is rated several times faster | `HistoryTest/runs/2026-12-01_101500Z_runtime-deepseek-671b_ebd4065` |
| The same drive read about 1.3x slower on a later day (387 to 423 MB/s) | `2026-12-01_144858Z_runtime-deepseek-671b_169dfa6` |
| After about 1.3 TB of writes the disk slowed to about 0.07 GiB/s | `2026-11-29_200000Z_ollama_df7b3cf` |
| A fuse stopped on a full disk after 8 of 9 shards | `2026-11-30_033000Z_ollama_df7b3cf` |
| One model file on A: had a single flipped bit with no write to it (refused by the SHA-256 check) | `2026-12-01_153100Z_runtime-cube_a179ac3` |
| Extra parallel readers (page-in prefetch) made a disk-bound run slower: 471.8 s vs 346.3 s to the first token | `2026-12-01_144858Z_runtime-deepseek-671b_169dfa6` |
| Windows could not commit memory for a thread (page file too small) during a 30B run | `2026-12-01_101500Z_runtime-nns-moe-pc_babcc61` |

What actually wears or slows a drive, so the safeguards aim at the right thing:

- **Heat (NVMe).** Sustained reads at full speed heat the controller; past its limit it throttles, often to a
  fraction of its rated speed. This is the most likely cause of speed falling within a long run, and it recovers
  when the drive cools. Reads at a lower, steady rate stay cooler.
- **Writes (SSD wear and slow-down).** NAND endurance is spent by writes, not reads. Converting, fusing and growing
  models writes hundreds of GB; when an SSD's fast write cache fills, writes collapse to the native NAND speed
  (the 0.07 GiB/s collapse above). A nearly full drive makes both worse. Paging to the system drive when RAM runs
  short also turns a read workload into a write workload.
- **Seeks (HDD).** Several readers pulling different slices make the heads jump; that is slow and wears the
  actuator. HDD workload ratings (TB per year) count reads as well as writes.
- **Read disturb (SSD).** Very heavy re-reading of the same blocks makes the controller refresh them in the
  background, which costs some writes and some speed. Minor next to the above, but it grows with read volume.
- **Silent corruption.** Flipped bits happen on long-running, hot or ageing hardware. The SHA-256 checks at load
  already refuse damaged files; the safeguards here add early warning, not repair.

Pure reads do not use up an SSD the way writes do. The real risks of sliced loading are heat throttling, write
spill (paging, temporary files, re-conversion), seek thrash on HDDs, and sheer read volume. The safeguards below
address these risks for sliced reads and for the large files NEXUS writes. What is not covered yet is listed at the end
of section 2 and in section 6; the open checks are in
[roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md](../roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md).

## 2. How it works

`crates/nexus-ollama/src/storage_guard.rs` holds one `StorageGuard` per run, shared by all reader threads. Before
each slice is read the reader asks the guard how long to wait; after the read it reports the bytes and the time it
waited. The guard never sleeps itself: the reader sleeps in 100 ms steps and stops at once when the run is
cancelled.

| Id | Safeguard (Safeguards page title) | Default | What it does |
|---|---|---|---|
| DRV-1 | Drive Read-Rate Cap for Sliced Models (`storage_read_rate_cap`) | off | Token bucket with one second of credit: sustained reads stay at or below the cap (1 GiB/s from the desktop, any 1..=65536 MiB/s from the request or CLI). Each wait is at most 30 s |
| DRV-2 | Drive Slowdown Cool-Down for Sliced Models (`storage_slowdown_cooldown`) | on | Read speed of all readers together is measured in 2-second windows (at least 64 MiB). The median of the first 15 windows (about 30 s) is the baseline (a median since 2026-12-06: a model partly still in RAM made a best-of baseline far too high on the owner's PC). Two windows in a row under half the baseline record a `slowdown` event and pause reads 3 s. At most 20 cool-downs per run; after that the guard records `slowdown-persistent` and only reports. Time the guard itself paused is not counted as drive time |
| DRV-3 | Drive Read-Volume Budget Warning (`storage_read_volume_budget`) | on | Counts every byte read; one `volume-warning` event when a run passes 2 TiB (CLI: any GiB). Never stops the run |
| DRV-7a | Free-Space Floor for Model Writes (`storage_write_free_floor`) | on | Every model write (slice fuse; since DRV-15 also conversion to `.nexus`/`.nxm`, growth and native merge). Before each output shard, and every 4 GiB written, the free space of the output drive must cover what is still to be written plus 16 GiB (CLI: any GiB). Otherwise the fuse stops with `disk-floor`; the shards already written stay for `--resume` |
| DRV-7b | Pause Model Writes When the Drive Slows (`storage_write_slowdown_pause`) | on | Every model write, as DRV-7a. Write speed is measured over the time spent inside write calls (not the merge maths), in windows of 256 MiB. The best of the first three is the baseline; two windows in a row under half of it record `write-slowdown` and pause writes 5 s, at most 20 times |
| DRV-13 | Automatic Drive Throttle for Long Runs (`storage_auto_throttle`) | off | Sliced reads and every model write (fuse, conversion, growth, merge). A built-in monitor learns the drive's top speed (the 90th percentile of full-speed windows over the last 30 minutes, so a cached start does not inflate it) and how busy the run kept the drive over the last two minutes (for writes: the share of wall time spent inside write calls, so a compute-bound fuse is never slowed). After 5 minutes of constant work it throttles to 80 % of the top speed for 2 minutes, then runs 30 s at full speed, and repeats. A burst that no longer reaches 75 % of the top speed lowers the next level by 10 points (down to 50 %); a burst at 90 % or more raises it again (up to 80 %). When the run stops keeping the drive busy, the throttle lets go. The report's `throttle` object holds the learned peak, levels, cycles, time throttled and a timeline of up to 720 samples (speed, cap, phase). CLI levels: `--throttle-high-pct`, `--throttle-low-pct` |
| DRV-15 | Same write safeguards for conversions, growth and merges (no new switch) | follows DRV-7a, DRV-7b, DRV-13 | The job that converts, grows or merges a model builds one write guard from the three write switches above and enters it on its worker thread; the writers underneath (`.nexus` staging file and its final copy, the `.nxm` v2 file, the grown or merged GGUF) wrap their output file in `GuardedWrite`, which applies it. A conversion checks the floor before it creates anything and again before the final copy, which needs the whole payload a second time on the same drive. Native merge and growth jobs record the guard's report in their result (`storage_write`); conversions print one log line when the guard acted. CLI: `nexus-ollama compile ... --min-free-gib N --write-slowdown-pause --auto-throttle` |
| DRV-14 | Pause Long Runs When RAM or CPU Runs Short (`resource_guard`) | off | Sliced reads and every guarded model write. A monitor (`resource_monitor.rs`) reads the machine's free RAM and CPU busy share at most once a second (Linux `/proc/meminfo` and `/proc/stat`, and since 2026-12-26 [the memory limit of a container](memory-limits.md); Windows `GlobalMemoryStatusEx` and `GetSystemTimes`). When free RAM stays under 10 % of installed RAM, or the CPU stays over 95 % busy, for 3 readings in a row, the run pauses 2 s between reads or writes (at most 200 pauses, each at most 30 s). Reports gain `resource` (lowest free RAM, highest CPU, pauses, a timeline of up to 720 readings, events `ram-low`, `cpu-high`, `pause`). CLI: `--resource-guard`, `--min-free-ram-pct` on `slice-run`, `slice-fuse` and `compile`. GPU source (2026-12-12): `--resource-gpu` adds GPU load and power from driver counters (`gpu_telemetry.rs`: Linux sysfs, `nvidia-smi`, Windows `typeperf`; never a GPU device or submission) read every 5 s on a helper thread; `--max-gpu-pct` makes sustained GPU load pause the run (off unless set). Free RAM counts clean pages of mapped model files as free, like DRV-9 |
| DRV-8 | Read Drive Temperature During Long Reads (`storage_drive_health`) | off | Sliced reads (`slice-run`, desktop slice run). Every 30 s the model drive's temperature is read with normal-user rights (Windows: `IOCTL_STORAGE_QUERY_PROPERTY` temperature property and the NVMe health log on the volume opened with no data access; Linux: hwmon `temp1_input`). At or above the limit (the drive's warning level minus 5 °C, else 70 °C; CLI `--drive-hot-c`) the run pauses 10 s, then reads again at once (at most 120 pauses). Reports gain `drive_health` (readings, highest, pauses, first full reading incl. NVMe wear and media errors) and `drive-hot` events. Readings the OS refuses say `not_permitted`. CLI: `--drive-health`; one-off reading: `nexus-ollama drive-health <path>` |
| DRV-9 | Paging guard (`NEXUS_PAGING_GUARD`) | on | Optional private weight copies in the native runtime: the NNS input-major copies and DRV-5 hot expert copies. Before each copy NEXUS reads free RAM and the memory the OS can still commit (Windows commit left = RAM plus page file, Linux `MemAvailable + SwapFree`; read at most every 0.5 s). If the copy plus 2 GiB headroom would not fit in free RAM, or would pass the commit limit (the 30B `os error 1455` case), the copy is skipped and the run uses the plain path with the same output; one stderr line with sizes only. `NEXUS_PAGING_GUARD=0` turns it off. Since 2026-12-12 "free RAM" is the larger of the OS's available RAM and installed RAM minus the machine's commit charge minus 1/8 of RAM: Windows reports a mapped model file's resident pages as in use, which made the guard refuse every hot-expert copy at 0.4 GiB free during the 671B PC run, although those clean pages are dropped without paging |
| DRV-10 | Re-Check Model Files Before Long Reads (`storage_integrity_watch`) | off | Desktop slice runs. Before reading, each model file whose last check is older than 7 days is hashed (SHA-256) and compared with the ledger `integrity-ledger.json` next to the runtime's state. Same size and time but different bytes, confirmed by a second read: the run stops ("changed on the drive without being written"). A read that differs once but matches on the second read: warning only (memory or read path, the DRV-16 pattern). A rewrite (new size or time) gets a new baseline. Outcomes show on the Drive health card by file name. CLI: `nexus-ollama integrity-check --ledger F [--max-age-days 7] FILES...` |
| DRV-5 | RAM copies of hot MoE experts (`NEXUS_HOT_EXPERT_CACHE=<GiB>`, not a Safeguards switch yet) | off | Native runtime, MoE models run from their memory map. Each routed-expert tensor read at least 3 times (`NEXUS_HOT_EXPERT_CACHE_MIN_HITS`, at least 2) is copied once into RAM, until the budget (clamped to half the installed RAM) is used; later reads come from the copy, so the drive is not asked again when the page cache has dropped those pages. Copies stay until the model unloads (no eviction). Logits are bit-identical. Cannot be on together with NNS-9 elastic precision. Counters: `NexusEngine::hot_expert_cache_stats()` (hits, hit bytes, mapping reads, refused for budget) |
| DRV-6 | One ordered reader for memory-mapped models larger than RAM (`NEXUS_ORDERED_READER`, not a Safeguards switch yet) | on by itself on Linux when the weights are larger than half the RAM, with rests while they are all in memory (since 2026-12-26, `BML-13`); off elsewhere | Native runtime (`nexus-runtime`), any model run from its memory map. One background thread (`ordered_reader.rs`) pages in, while a layer runs, the NEXT layer's non-expert weights and the experts the router just chose, sorted by file offset and merged, one load per 4 KiB page after a hint to the system per 4 MiB piece (Linux `madvise(MADV_WILLNEED)`, Windows `PrefetchVirtualMemory`). A long prompt that needs nearly all experts gets the whole next layer ([how prompts are read](prompt-blocks.md)). Queue of 2 jobs; a full queue drops the job instead of making the compute wait; jobs 4 or more submissions old are skipped. `NEXUS_ORDERED_READER_MAX_MIBS=N` caps its read rate. Switched on, it replaces the 32-thread `NEXUS_EXPERT_PREFETCH`, which measured slower on the 671B; it does not start by itself when that switch is set. `NEXUS_ORDERED_READER=0` turns it off. A reader that started by itself [rests](prompt-blocks.md#24-reading-ahead) after 64 jobs that found everything in memory; `NEXUS_ORDERED_READER=1` never rests. Logits are bit-identical (reads only). Counters: `NexusEngine::ordered_reader_stats()`, also in the output of [`latency_lab`](../commands/latency-lab.md) |
| DRV-4 | One Ordered Reader on Spinning Disks (`storage_hdd_single_reader`) | on | Reads the drive type of the model's first file (Linux: `/sys/dev/block/<major>:<minor>/queue/rotational`; Windows since 2026-12-05: the volume's seek penalty, DRV-4b; macOS since 2026-12-07: the `SolidState` value from `/usr/sbin/diskutil info -plist`, tested on sample output but not yet run on a Mac). On an HDD, the run uses one reader in plan order instead of several |

```mermaid
sequenceDiagram
  participant W as slice reader (one of N)
  participant G as StorageGuard (shared)
  participant D as drive
  W->>G: before_read(bytes)
  G-->>W: wait (rate cap + pending cool-down, <= 30 s)
  W->>W: sleep in 100 ms steps unless cancelled
  W->>D: positional reads of the slice
  W->>G: after_read(bytes, waited)
  G->>G: window throughput vs baseline, volume budget, events
```

Where it applies today:

- **Desktop:** Model Workshop › Big models › "Load every slice" (`POST /v1/nexus/tasks/slice-run`). The runtime reads
  the switches from its safeguard registry (Runtime › Safeguards, category "storage health"): the rate cap, the
  cool-down, the volume warning, the HDD single reader, the automatic throttle, the drive temperature, the file
  re-check and `resource_guard`. The request can only choose the cap's rate (`read_rate_mib`, 1..=65536, default
  1024). The run summary shows a "Drive safeguards" line, and the full report has a `storage` object.
- **Desktop, fuse:** Model Workshop › Big models › fuse (`POST /v1/nexus/tasks/slice-fuse`) reads the two
  `storage_write_*` switches, `storage_auto_throttle` and `resource_guard`; the fuse summary has a "Drive safeguards"
  line and the report a `storage_write` object.
- **Desktop, drive-health card (DRV-11):** Runtime › Safeguards shows a "Drive health" card above the switches: the
  drive safeguards' summary of the last slice run (reads) and the last slice fuse (writes) since the runtime started,
  and, only while "Read Drive Temperature During Long Reads" is on, the models drive's temperature, warning level and
  NVMe wear, spare and media errors (or "needs administrator rights" / "not offered by this drive"). It reads
  `GET /v1/nexus/storage/reports` (management read: token + local origin). With the switch off the runtime does not
  touch the drive. Reports are kept in memory only, one per kind.
- **Integrity watch (DRV-10):** with "Re-Check Model Files Before Long Reads" on, a desktop slice run first checks
  the model's files against the local ledger and re-hashes those not checked for 7 days. On the owner's NVMe the nine
  files of the 671B model took 923 s the first time and 507 s the second
  ([`2026-12-07_083000Z`](../../HistoryTest/runs/2026-12-07_083000Z_drive-safeguards_62eb706/RUN.md)).
  That build read each file once. Now the first check of a file reads it twice, so expect about twice as long for it.
  A damaged file stops the run before the model is used; the Drive health card says which file and what to do (copy
  again, `chkdsk`, the maker's tool; for a one-off wrong read, a RAM test). From a terminal:
  `nexus-ollama integrity-check --ledger A:\nexus-tests\integrity-ledger.json A:\models\big\*.gguf`.
- **CLI, fuse:** `nexus-ollama slice-fuse ... --min-free-gib N --write-slowdown-pause --auto-throttle` (off unless given).
- **CLI, automatic throttle on reads:** `nexus-ollama slice-run ... --auto-throttle [--throttle-high-pct 80] [--throttle-low-pct 50]`.
- **CLI:** `nexus-ollama slice-run --read-rate-mib N --slowdown-cooldown --read-volume-warn-gib N --hdd-single-reader`
  (all off unless given), see [commands/nexus-ollama-big-model.md](../commands/nexus-ollama-big-model.md).
- **Profiles:** "Strict Offline (Everything On)" turns every safeguard on, including the rate cap and Strict Offline
  Mode; "Standard (Default)" and the others use the defaults above.

Not covered yet: the native runtime's memory-mapped per-token reads of models larger than RAM. The operating system
pages them in, so there is no read call to pace. DRV-5 (RAM copies of hot experts) and DRV-6 (one ordered reader) are
built to lower and order those reads; both are off by default, and section 6 has their first measurements. Drive
temperature (DRV-8) is watched during sliced reads only, not during writes.

## 3. How it is secure

Threat model: the safeguards protect the person's hardware and the rest of their computer from a long run (a
denial of service against their own machine), and must never become a way to hang or crash the runtime.

| Control | Standard |
|---|---|
| Every wait is capped (30 s), slept in 100 ms steps that honour Cancel; cool-downs and events are bounded (20, 256) | CWE-400, NIST SC-5, SC-6 |
| All settings range-checked (`StorageGuardConfig::validate`); out-of-range values are refused, never clamped silently; the HTTP route checks `read_rate_mib` first | CWE-20, ASVS V5.1 |
| The on/off state comes only from the runtime's registry, never from a request; switching one off is audited like every safeguard (`nxguard_` receipts) | NIST AC-3, AU-2, CM-5 |
| Saturating byte counters | CWE-190 |
| The automatic throttle only lowers a rate, never stops a run; its floor is a share of the drive's own measured speed; every wait is capped at 30 s and honours Cancel; its timeline (720) and events (128) are bounded; its levels and times are range-checked | CWE-400, CWE-20, NIST SC-5 |
| Fuse, conversion, growth and merge check free space before they write and stop before the drive fills (fail closed), leaving no partial or staging file; an unreadable free-space figure is recorded, not trusted | CWE-400, CWE-459, NIST SC-5 |
| The resource guard only delays work, never stops it or changes data; its pauses (200), timeline (720) and events (128) are bounded; an unreadable counter counts as unknown and never pauses; its settings are range-checked | CWE-400, CWE-20, NIST SC-5, SC-6 |
| The conversion/growth guard is scoped to the job's own thread and ends when the job does (a value that cannot leave the thread restores the previous state on drop), so one job's settings never leak into another's; outside a scope writes pass straight through | CWE-664, NIST SC-4 |
| Drive detection reads fixed sysfs paths built from two integers (Linux), or opens `\\.\<letter>:` built from an allow-listed drive root the OS returns, with no read or write access, for one property query (Windows); never a path from input | CWE-22, CWE-73, NIST AC-6 |
| A poisoned lock or an unreadable sysfs entry turns the safeguard into a no-op for that call (fail-safe for availability; the run's own checks are unchanged) | NIST SI-17 |
| The safeguards change when bytes are read, never what is read: digests, coverage and determinism checks are untouched | CWE-345 |

## 4. How to use it

1. Open NEXUS Desktop › Runtime › Safeguards, filter "storage health". The cool-down, volume warning and HDD
   single-reader switches are on; the read-rate cap is off.
2. On a laptop, a drive without a heatsink, a shared drive or an HDD, turn on "Drive Read-Rate Cap for Sliced
   Models".
3. Model Workshop › Big models: choose the model and press "Load every slice". After the run, the summary line
   "Drive safeguards" shows the drive type, bytes read, slow windows, cool-downs and time waited.

CLI example (owner's PC, a model on A:, rate-capped at 800 MiB/s with cool-downs):

```
nexus-ollama slice-run --model A:\models\deepseek\DeepSeek-V3-Q4_0-00001-of-00009.gguf --sweeps 2 \
    --read-rate-mib 800 --slowdown-cooldown --read-volume-warn-gib 1024 --out A:\nexus-tests\drv\report.json
```

HTTP example (management token required):

```
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"model":"/models/qwen.gguf","sweeps":2,"read_rate_mib":512}' http://127.0.0.1:11436/v1/nexus/tasks/slice-run
```

CLI example (DRV-15, a conversion on A: that keeps 50 GiB free and throttles itself on a long write):

```
nexus-ollama compile A:\models\qwen3-30b.gguf -o A:\nexus-tests\drv15\qwen3-30b.nexus \
    --min-free-gib 50 --write-slowdown-pause --auto-throttle
```

The JSON summary gains `storage_write` (bytes, write speed, cool-downs, throttle report) when a flag is given.

## 5. Dependencies

`windows-sys` `=0.61.2` (Windows builds only; features `Win32_Foundation`, `Win32_Security`, `Win32_Storage_FileSystem`,
`Win32_System_IO`, `Win32_System_Ioctl`) for the drive-type query. It was already in `Cargo.lock` (through tokio, mio
and nexus-runtime), so no new crate enters the build. Everything else in `storage_guard.rs` is the Rust standard
library; the runtime route uses crates it already had.

## 6. Limitations and known risks

- Slowdown detection is a heuristic. A drive shared with another heavy program also reads as "slow"; the guard
  then pauses, which is harmless but costs time. Turn the switch off for controlled benchmarks.
- The cool-down baseline is the median of the first 15 windows. If the page cache serves more than half of the
  first 30 seconds from RAM, the baseline is still too high and later windows look slow; the cap of 20 cool-downs
  bounds the cost. The automatic throttle uses a rolling 30-minute percentile instead, which recovers on its own.
- The PC soak of 2026-12-05 showed that once an NVMe drive slows over a long read, fixed 3 s cool-downs do not bring it
  back (plan row DRV-12). The slowdown itself is archived from two later runs on the same PC with a 404 GB model: sweeps
  at 0.82 and then 0.072 GiB/s
  ([`2026-12-07_091500Z`](../../HistoryTest/runs/2026-12-07_091500Z_drive-safeguards_62eb706/RUN.md)), and at 0.58,
  0.06 and 0.23 GiB/s
  ([`2026-12-08_190000Z`](../../HistoryTest/runs/2026-12-08_190000Z_drive-safeguards_8883a36/RUN.md)).
- The automatic throttle (DRV-13) is meant to act before that, but it has not been shown to help. It was on in both of
  those runs and never started a throttled phase (0 cycles), so the drive slowed anyway. In the first run heat was not
  the reason: the drive stayed at 40 to 45 °C. The throttle has not been tried on a long fuse on the PC yet.
- The automatic throttle is off by default because it lengthens long runs. With the default times (120 s throttled,
  30 s at full speed) the average is 84 % of the top speed at the 80 % level, about 1.2 times the reading time, and
  60 % at the 50 % level, about 1.7 times. These factors are calculated from the settings, not measured. Turn it on
  for long conversions, fuses and sweeps on a drive you want to spare, not for benchmarks.
- The resource guard sees the whole machine, so a run's own use counts too: a run that needs most of the RAM by
  itself pauses repeatedly with the guard on (at most 200 times). Its CPU ceiling (95 %) is deliberately high, since
  long runs keep cores busy on purpose. GPU load is read only when a CLI run asks for it with `--resource-gpu`; the
  desktop switch watches RAM and CPU.
- Drive temperature is read only with "Read Drive Temperature During Long Reads" on (DRV-8, off by default). With it
  off, the cool-down infers trouble from speed alone.
- Memory-mapped per-token reads in the native runtime are not paced yet (see section 2).
- In conversions and growth the guard's waits (each at most 30 s) are plain sleeps: Cancel is seen between tensors,
  so it can take up to about 30 s longer to take effect while the guard is pausing. Since the second DRV-15 step
  (2026-12-06) copies into the composite component store (ingest, file sets, unpack, compaction) and `.nxu` update
  files (sign, pack, unpack tasks) are guarded too, and since 2026-12-07 so are the `.nxu` files that LoRA and passive
  training write. The updates that network training receives and combines are covered since 2026-12-26. Still not
  covered: small JSON side files (sizes in MB).
- On Windows the drive type reads as unknown for mount folders, network shares and volumes without a drive letter, and
  on macOS when `diskutil` gives no answer within 5 s. DRV-4 keeps the requested readers there. The macOS detection
  has not been run on a Mac yet.
- A Windows volume spanning several disks (Storage Spaces, RAID) reports the seek penalty the volume driver gives,
  which may not match every member disk.

- DRV-6 ordered reader: measured on Linux on 2026-12-26 with a 10.4 GB model and 6 GB of memory (faster for prompts and for writing) and with the same model in memory (no difference), see [how prompts are read](prompt-blocks.md). On Windows it stays off until `BML-PC-5` shows the same there; the single run on the owner's PC (671B, [`2026-12-09_071355Z`](../../HistoryTest/runs/2026-12-09_071355Z_drive-safeguards_565e6d2/RUN.md)) was slower with it: the first token came after 1,017 s instead of 165 s, but the drive was already slow while that run loaded (245 against 552 MB/s), so the reader may not be the only cause. The reader's look-ahead may evict pages of the running layer on a machine with almost no free RAM; the 2-job queue keeps the look-ahead to about one layer.

- DRV-5 hot expert copies: no saving has been shown on a model larger than RAM. In the same run, budgets of 16 and 32 GiB read as much from the drive as no cache, but the DRV-9 paging guard reported too little free RAM, so probably few or no copies were made. The guard's free-RAM reading was corrected on 2026-12-12 and the run has not been repeated. Copies are anonymous memory, so they take RAM away from the page cache; a budget near the free RAM can make things slower or push the machine to swap. Copies are never evicted: the first experts to reach the read threshold keep their place even if routing later shifts. Use `NEXUS_HOT_EXPERT_CACHE` with a budget well under free RAM until a repeat on the PC gives a recommended size.

- DRV-8 drive readings: many drives and drivers expose no temperature to a normal user (USB enclosures, some RAID and virtual disks, Linux without the NVMe hwmon or `drivetemp`); then nothing pauses and the report says why. The NVMe health log may need administrator rights on Windows and always does on Linux; NEXUS reports `not_permitted` and never elevates. On the owner's PC a normal user could read 44 °C from the NVMe drive with its health log and 35 °C from the HDD, whose driver offered no health log ([`2026-12-07_080000Z`](../../HistoryTest/runs/2026-12-07_080000Z_drive-safeguards_62eb706/RUN.md)). Only reads are watched, not writes.

- DRV-14 GPU source: utilisation comes from driver counters and is an approximation (Windows sums the 3D engine counters of all processes, capped at 100 %, so with several GPUs it is an upper bound for the busiest one). AMD and Intel GPUs on Windows report no power. Reading the counters starts a short-lived tool every 5 s (about 1 s on Windows).

- DRV-16 (2026-12-12): the owner's 4 TB NVMe (A: and C:) paused I/O for about 5 s (reads) and 7 s (writes) and a crash dump failed to write to it, so the wrong-read sweeps have two suspects: the drive path and RAM. `nexus-ollama drive-latency` (stalls, per-block digests, two-pass compare) and `nexus-ollama mem-soak` (RAM-only) tell them apart; see PC-DRV-16b in the plan and `HistoryTest/runs/2026-12-12_184533Z_drive-safeguards_331c775`.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Run slower than before | The read-rate cap is on, or cool-downs fired: check the `storage` events in the report. Turn the cap off for a fast, well-cooled drive |
| `read_rate_mib must be 1 to 65536` | The request's rate is out of range |
| `slowdown-persistent` event | 20 cool-downs did not restore the speed: check the drive's temperature, free space and health (SMART), and whether another program is using it |
| Drive type "unknown" | A network or virtual drive, a Mac where `diskutil` gave no answer, or on Windows a path on a mount folder or a volume without a drive letter; DRV-4 does nothing there |
| `disk-floor: ... GiB free, ... still to write plus a ... floor` | The fuse stopped before the drive filled. Free space (or choose another drive), then run the same fuse with `--resume`; or switch "Free-Space Floor for Model Writes" off |
| `write-slowdown` events in a fuse | The drive's fast write cache filled or it got hot. Expected on long fuses; a drive that stays slow (`write-slowdown-persistent`) may be nearly full or worn |
| Long run slower than expected with `throttle-on` / `level-down` events | The automatic throttle is on and the bursts showed the drive slowing. That is its purpose; switch "Automatic Drive Throttle for Long Runs" off for full speed |
| `throttle` never engaged | The run was shorter than 5 minutes, or it did not keep the drive busy (compute-bound) |
| Conversion or growth fails with `disk-floor:` | The output drive would drop under the free-space floor (16 GiB from the desktop). A conversion needs about twice the output size free while it runs (staging file plus final copy). Free space or convert to another drive |
| `volume-warning` | The run read more than the budget; consider fewer sweeps, a RAM cache, or moving the model to a drive meant for heavy reads |

## 8. Test evidence

Unit tests in `storage_guard.rs` (11) and `fourth_mode_safeguards.rs` (`storage_safeguards_have_their_defaults_and_toggle`),
archived in [`2026-12-02_063138Z_drive-safeguards_5f4d4bd`](../../HistoryTest/runs/2026-12-02_063138Z_drive-safeguards_5f4d4bd/RUN.md)
(22 passed) and [`2026-12-02_063211Z_drive-safeguards_5f4d4bd`](../../HistoryTest/runs/2026-12-02_063211Z_drive-safeguards_5f4d4bd/RUN.md)
(9 passed). DRV-7 and DRV-4b (2026-12-05): `write_guard.rs` (9 tests), the fuse test
`fuse_write_guard_reports_and_stops_at_the_floor` and the two new registry switches in
[`2026-12-05_195640Z_drive-safeguards_e8d0c2b`](../../HistoryTest/runs/2026-12-05_195640Z_drive-safeguards_e8d0c2b/RUN.md) (32 passed) and
[`2026-12-05_195643Z_drive-safeguards_e8d0c2b`](../../HistoryTest/runs/2026-12-05_195643Z_drive-safeguards_e8d0c2b/RUN.md) (9 passed);
desktop summary lines in [`2026-12-05_195656Z_desktop-ui_e8d0c2b`](../../HistoryTest/runs/2026-12-05_195656Z_desktop-ui_e8d0c2b/RUN.md)
(260 of 261 passed, 1 skipped). The Windows drive-type query was type-checked for Windows in the cloud and ran on the
owner's PC on 2026-12-05 (below). DRV-13 (2026-12-06): `auto_throttle.rs` tests and the median baseline test in
[`2026-12-06_084325Z_drive-safeguards_52e7bed`](../../HistoryTest/runs/2026-12-06_084325Z_drive-safeguards_52e7bed/RUN.md) (43 passed),
full runtime lib in [`2026-12-06_084238Z_drive-safeguards_52e7bed`](../../HistoryTest/runs/2026-12-06_084238Z_drive-safeguards_52e7bed/RUN.md) (928 passed).
PC run 2026-12-05 (`DRV-12`, two 1.9 TB reads; see the plan row): drive types right on Windows; its text summaries,
not the raw reports, are archived in
[`2026-12-07_100000Z_benchmarks_62eb706`](../../HistoryTest/runs/2026-12-07_100000Z_benchmarks_62eb706/RUN.md).
The throttle was on in the PC reads of 2026-12-07 and 2026-12-08 (section 6) and never started. Both runs are recorded
as failed, because 4 and 10 slice reads of 242 did not match the other sweeps (DRV-16).
DRV-15 (2026-12-06): `tests/convert_write_guard.rs` (4: identical guarded output, floor stop with no leftovers for
`.nexus` and `.nxm`, scope nesting) with the nexus-ollama lib and compile suites in
[`2026-12-06_085743Z_drive-safeguards_1faf6b4`](../../HistoryTest/runs/2026-12-06_085743Z_drive-safeguards_1faf6b4/RUN.md) (120 + 11 + 4 + 3 passed);
`growth_writes_go_through_the_drive_write_guard` and `drive_write_config_follows_the_switches` in
[`2026-12-06_085754Z_drive-safeguards_1faf6b4`](../../HistoryTest/runs/2026-12-06_085754Z_drive-safeguards_1faf6b4/RUN.md) (runtime lib 929 passed) and
[`2026-12-06_090031Z_drive-safeguards_1faf6b4`](../../HistoryTest/runs/2026-12-06_090031Z_drive-safeguards_1faf6b4/RUN.md) (grow 10, runtime integration 62, desktop routes 3 passed;
`desktop_tasks_server` fails the same way on clean main: a pre-existing hard-link check in this container);
composite store and `.nxu` writers (part 2) in [`2026-12-06_201449Z_drive-safeguards_3146d2b`](../../HistoryTest/runs/2026-12-06_201449Z_drive-safeguards_3146d2b/RUN.md) (nexus-ollama 121 + 5 + 2 + 4, runtime lib 934, nxu_cli 1, desktop routes 3 passed);
DRV-14 (2026-12-07): `resource_monitor.rs` (8 tests) and wiring in [`2026-12-07_033032Z_drive-safeguards_1524579`](../../HistoryTest/runs/2026-12-07_033032Z_drive-safeguards_1524579/RUN.md) (nexus-ollama 130 + 5, runtime lib 949, grow 10, desktop routes 3 passed); Windows type-check in [`2026-12-07_033253Z_drive-safeguards_1524579`](../../HistoryTest/runs/2026-12-07_033253Z_drive-safeguards_1524579/RUN.md);
Windows type-check in [`2026-12-06_090337Z_drive-safeguards_1faf6b4`](../../HistoryTest/runs/2026-12-06_090337Z_drive-safeguards_1faf6b4/RUN.md).

DRV-6 (2026-12-07): `ordered_reader.rs` (5 unit tests), `tests/ordered_reader.rs` (off by default, bit-identical logits with the reader on, 24 read-ahead jobs on the synthetic MoE, drop joins the reader) and the `nns_moe` regression (9) in [`2026-12-07_070305Z_drive-safeguards_f0504e3`](../../HistoryTest/runs/2026-12-07_070305Z_drive-safeguards_f0504e3/RUN.md), 15 passed. Speed on a model larger than the memory (2026-12-26, Linux): [`2026-12-26_130000Z_runtime-bml_bc1aca8`](../../HistoryTest/runs/2026-12-26_130000Z_runtime-bml_bc1aca8/RUN.md). One PC run on the 671B on 2026-12-09, slower with the reader on, recorded as failed (section 6): [`2026-12-09_071355Z_drive-safeguards_565e6d2`](../../HistoryTest/runs/2026-12-09_071355Z_drive-safeguards_565e6d2/RUN.md).

DRV-5 (2026-12-07): `hot_cache.rs` (3 unit tests) and `tests/hot_expert_cache.rs` (3: bit-identical logits, second run served from RAM, tiny budget caches nothing, exclusive with elastic precision) plus regression (nexus-ollama lib 133, runtime lib 959, `nns_moe` 9, `ordered_reader` 1) in [`2026-12-07_071150Z_drive-safeguards_2c71a1f`](../../HistoryTest/runs/2026-12-07_071150Z_drive-safeguards_2c71a1f/RUN.md), 1,105 passed. The same PC run of 2026-12-09 showed no saving, most likely because no copies were made (section 6); the repeat (PC-DRV-5) is open.

DRV-8 (2026-12-07): `drive_health.rs` (6 tests: NVMe health log and Windows temperature descriptor parsing with bad buffers, Linux NVMe and drivetemp sysfs layouts, heat-pause watcher with limits) and the guard's `drive-hot` pause and report, plus regression (nexus-ollama lib 140, runtime lib 959 incl. the 22-entry registry) in [`2026-12-07_072332Z_drive-safeguards_ed7bb10`](../../HistoryTest/runs/2026-12-07_072332Z_drive-safeguards_ed7bb10/RUN.md), 1,099 passed; Windows type-check clean. Real readings on the owner's PC, one per drive: [`2026-12-07_080000Z_drive-safeguards_62eb706`](../../HistoryTest/runs/2026-12-07_080000Z_drive-safeguards_62eb706/RUN.md).

DRV-9 (2026-12-07): `paging_guard.rs` decision tests (headroom, commit limit first, unknown readings never refuse, no overflow) and regression (nexus-ollama lib 142, runtime lib 968, `nns_moe` 3, `hot_expert_cache` 9) in [`2026-12-07_075359Z_drive-safeguards_9f0ba74`](../../HistoryTest/runs/2026-12-07_075359Z_drive-safeguards_9f0ba74/RUN.md), 1,122 passed. The real low-page-file case has not been run on the PC yet (PC-DRV-9).

DRV-14 GPU source, DIAG-2 GPU power and the DRV-9 reclaimable-RAM fix (2026-12-12): `gpu_telemetry.rs` parsers (sysfs, nvidia-smi, typeperf, merge), resource guard GPU pauses, `room_without_paging` with the owner's PC numbers; `HistoryTest/runs/2026-12-12_122644Z_drive-safeguards_b5926e8`. Still open on the PC: PC-DRV-14 and the PC-DRV-5 repeat.

DRV-11 (2026-12-07): drive-health card (`claude-ui/src/lib/driveHealth.ts`, `views/RuntimeDriveHealth.tsx`, 6 tests incl. hostile and malformed answers) and the runtime route (`storage_reports.rs`, route test: token required, no drive read while the switch is off) in [`2026-12-07_080503Z_claude-ui_082076f`](../../HistoryTest/runs/2026-12-07_080503Z_claude-ui_082076f/RUN.md): claude-ui 351, desktop core 337, runtime 2 passed.

DRV-10 (2026-12-07): `integrity_watch.rs` (3 tests: every verdict incl. a silent change with the time kept, ledger round trip and damaged ledgers, non-files and stop), the desktop slice-run gate end to end (`integrity_watch_task`: off = nothing hashed; on = baseline, then a silent change stops the run and the report says `changed` by file name only), CLI smoke and the card in [`2026-12-07_083114Z_drive-safeguards_956790c`](../../HistoryTest/runs/2026-12-07_083114Z_drive-safeguards_956790c/RUN.md): nexus-ollama lib 152, runtime lib 969, 2 route/task tests, claude-ui 353 passed. The first attempt [`2026-12-07_082845Z_drive-safeguards_956790c`](../../HistoryTest/runs/2026-12-07_082845Z_drive-safeguards_956790c/RUN.md) failed on a second hard-coded safeguard count (fixed).
