# CPU topology and measured memory bandwidth in the hardware profile

Roadmap: `MDC-1` ([multi-device plan](../roadmap/MULTI-DEVICE-COMPUTE-PLAN.md)) and `RTM-1`
([runtime methods plan](../roadmap/RUNTIME-METHODS-PLAN.md)). Added 2026-12-07.

## 1. Overview

`HardwareProfile` (crates/nexus-runtime/src/hardware.rs) used to know only the logical CPU count and
guessed memory bandwidth from a formula (36 GB/s + 3.5 GB/s per core). CPU decode is memory-bandwidth bound,
and thread counts should follow physical cores, caches and NUMA nodes, so the profile now carries:

- `cpu_topology`: sockets, physical cores, logical CPUs, performance/efficiency cores on hybrid CPUs,
  L1d/L2 per core, total L3, and NUMA nodes with their CPUs and RAM. Always filled by `probe()`.
- `mem_bandwidth`: a measured read bandwidth sweep (1, 2, 4, ... threads), its peak and the thread
  "knee" (fewest threads reaching 90 % of the peak). Opt-in, because it costs about a second.

`evaluate_device_tune` (Tune for my device) uses the measured bandwidth when it is present and says so in
two new plan fields: `dram_bandwidth_mb_s` and `dram_bandwidth_source` (`measured` or `assumed`).

## 2. How it works

```mermaid
flowchart LR
  P[HardwareProfile::probe] --> T[cpu_topology::CpuTopology::probe]
  T -->|Linux| S[/sys/devices/system/cpu and node/]
  T -->|Windows| W[GetLogicalProcessorInformationEx]
  T -->|macOS| M[/usr/sbin/sysctl hw.*/]
  T -->|other / failure| F[fallback: logical CPU count only]
  P -->|NEXUS_BANDWIDTH_PROBE=1| B[mem_bandwidth::cached]
  W2[with_measured_bandwidth] --> B
  B --> D[evaluate_device_tune roofline]
```

- **Linux**: reads `cpu/online`, each CPU's `topology/physical_package_id` and `core_cpus_list`, cache
  `index*/{level,type,size,shared_cpu_list}` (L3 summed over distinct shared groups), hybrid lists
  `cpu_core/cpus` and `cpu_atom/cpus`, and `node/nodeN/{cpulist,meminfo}`.
- **Windows**: one `GetLogicalProcessorInformationEx(RelationAll)` call; package, core (efficiency class
  for hybrid parts), NUMA node and cache records.
- **macOS**: `sysctl -n` for `hw.packages`, `hw.physicalcpu`, `hw.logicalcpu`, `hw.perflevel{0,1}.physicalcpu`,
  cache sizes.
- **Bandwidth**: 256 MiB buffer of non-constant words (PRC-38b, 2026-12-21: raised from 64 MiB so the sweep clears any shipping CPU L3 — a Ryzen 9 5900X has 64 MiB L3 and X3D/EPYC up to 128 MiB — and measures DRAM, not cache), scoped threads sum disjoint chunks, best of 5 passes
  per thread count; cached once per process (`OnceLock`).
- `CpuTopology::default_compute_threads()`: physical cores, minus one on machines with more than 4 so the
  desktop stays responsive. `MDC-2` will use it for the matvec pool.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Huge or hostile sysfs/sysctl text exhausting memory | every file read capped at 64 KiB; CPU ids capped at 4096; inverted or overflowing ranges rejected | CWE-400, CWE-770, CWE-20 |
| Command injection through sysctl | fixed absolute path `/usr/sbin/sysctl`, fixed argument list, no shell | CWE-78 |
| Windows buffer misuse | buffer sized by the first call and capped at 16 MiB, kept 8-byte aligned; each record header decoded byte-wise and its declared length checked against the filled bytes before the body is copied into a zeroed local | CWE-125, CWE-787 |
| Probe memory / thread use | bandwidth buffer clamped 16-256 MiB, threads 1-64; freed before return | CWE-400, CWE-770 |
| Data races in the probe | scoped threads read disjoint chunks; no shared mutable state | CWE-362 |
| Crash on odd hosts | every probe falls back to the logical CPU count; panicked probe threads count as 0 | CWE-755 |
| Env switch abuse | `NEXUS_BANDWIDTH_PROBE` matched against an allow-list | NIST SI-10 |

No new dependencies: `windows-sys` 0.61.2 (already pinned, feature `Win32_System_SystemInformation`
already enabled), `serde`, std.

## 4. How to use it

```sh
# Print the whole profile with topology and measured bandwidth
nexus-fit --hardware

# Make every HardwareProfile::probe() in a process measure bandwidth (once per process)
NEXUS_BANDWIDTH_PROBE=1 nexus-runtime serve ...
```

From Rust:

```rust
let hw = nexus_runtime::hardware::HardwareProfile::probe().with_measured_bandwidth();
let threads = hw.cpu_topology.as_ref().map(|t| t.default_compute_threads());
let plan = hw.evaluate_device_tune(&request); // plan.dram_bandwidth_source == "measured"
```

Cloud values (4 vCPU VM, 2026-12-07): 1 socket, 4 physical / 4 logical, L1d 48 KiB, L2 2 MiB,
L3 504 MiB (host-reported), 1 NUMA node; bandwidth 11.1 / 23.3 / 38.9 GB/s at 1 / 2 / 4 threads, knee 4.

## 4b. Eco mode and energy per token (RTM-14)

- `NEXUS_ECO=1` sets the matvec thread count to the bandwidth knee when `NEXUS_MATVEC_THREADS` is not set. On a
  memory-bound machine this should give the same tokens per second with fewer busy cores.
- `nexus-runtime bench` reports `energy_j`, `joules_per_token` and `matvec_threads`. Energy comes from Linux
  powercap package zones (`/sys/class/powercap/*/energy_uj`, read-only, wrap-around handled). It is `null` when no
  counter is readable: VMs, Windows and macOS today, and Linux systems where the counter is root-only (the kernel
  restricted it after CVE-2020-8694). NEXUS never asks for privileges to read it and never estimates it.
- Compare with `python3 -I tests/real/runtime/thread_curve.py ... --threads default,eco --reps 3`.
- Cloud (4 vCPU, knee 4): Eco = default thread count, same tokens; energy not readable
  ([run](../../HistoryTest/runs/2026-12-07_220100Z_runtime-eco_4b9792b/RUN.md)).

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| windows-sys | =0.61.2 (already in the lock) | `GetLogicalProcessorInformationEx` | no new crate; RustSec advisories for windows-sys: none known as of 2026-12-07 (knowledge-based, run `cargo audit` to confirm) |
| serde | workspace | profile JSON | unchanged |

## 6. Limitations and known risks

- VMs report what the hypervisor shows: the cloud VM claims a 504 MiB L3 and one NUMA node.
- Windows NUMA nodes count only their first processor group (nodes spanning several groups are undercounted).
- Windows hybrid detection uses `EfficiencyClass`; machines with more than two classes are counted as
  "highest class = performance".
- The bandwidth probe measures read bandwidth only; write-heavy work (KV cache) is not covered.
- Windows and macOS code paths are compile-checked in the cloud; real values wait for the owner's PC pass.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `cpu_topology.source` is `fallback` | the OS source could not be read (containers without `/sys`, sandboxed apps); counts fall back to logical CPUs |
| `dram_bandwidth_source` is `assumed` | the profile was built without `NEXUS_BANDWIDTH_PROBE=1` or `with_measured_bandwidth()` |
| bandwidth much lower than expected | other programs were busy, or the machine is in power-saving mode; rerun idle |

## 8. Test evidence

- Unit tests: `cargo test --release -p nexus-runtime --lib -- cpu_topology mem_bandwidth hardware` (22 pass).
- Run folder: [2026-12-07_210652Z_runtime-topology_8a315ea](../../HistoryTest/runs/2026-12-07_210652Z_runtime-topology_8a315ea/RUN.md).
