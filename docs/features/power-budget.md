# Power-budget scaling from live hardware headroom (fourth mode "power" quality)

Added 2026-12-08. Code: `crates/nexus-runtime/src/power_budget.rs`. Shared by every fourth mode domain's
"Adaptive Hardware Proprioception & Power-Budget Scaling" profile rows.

**Where it is used today.** This is mostly a library. No command calls it, and chat requests
(`/v1/chat/completions`) are never scaled by it. `nexus-runtime` and `nexus-proxy` use it for one opt-in feature that
is off by default: a request under `/v1/nexus/` that carries the header `x-nexus-backpressure: 1`, or every request
under `/v1/nexus/` (except `/v1/nexus/layer/`) when the server was started with
`NEXUS_XIV_BACKPRESSURE_ALWAYS=1`. The server then answers
`503 backpressure_shed` to calls above the concurrency cap, and to every call other than GET at the lowest factor
(0.25). In `nexus-runtime` the width factor also makes the plans of `slices/configure` and `sweeps/start` and the
result of `models/carve` smaller. Details: [engine qualities](fourth-mode-xiv-engine-qualities.md), column 16.
`current_scale()`, `PowerScale::allowed()` and the example in section 4 are called only by tests so far.

## 1. Overview
Reads live RAM, thermal and battery headroom and turns it into a width factor (how much of a slice set,
batch or branch set to run) and a concurrency cap, so that a caller which applies them does less work before the
machine swaps, throttles or drains.

## 2. How it works
- `read_headroom()` (Linux): `/proc/meminfo` MemAvailable/MemTotal; every `/sys/class/thermal/thermal_zone*`
  temperature with its lowest passive/hot trip point (else critical − 15 °C, else 90 °C); the first battery in
  `/sys/class/power_supply` (status, capacity).
- `read_headroom()` (Windows): RAM from `GlobalMemoryStatusEx` and battery from `GetSystemPowerStatus`. No
  temperature is read there. Other platforms, macOS included, report `measured: false` and factor 1.0.
- `scale(&headroom, cores)` applies the policy; `PowerScale::allowed(n)` scales a requested count (at least 1).
- `current_scale()` = live reading for this machine's available parallelism.

| Signal | Factor |
|---|---|
| RAM free < 10 % / < 20 % / < 35 % | 0.25 / 0.5 / 0.75 |
| hottest zone ≥ limit / ≥ limit − 5 °C | 0.25 / 0.5 |
| discharging battery ≤ 10 % / ≤ 20 % | 0.25 / 0.5 |

Width factor = the smallest; concurrency = max(1, floor(cores × factor)). These are policy constants, not
measured optima.

## 3. How it is secure
Read-only (never writes cooling or power limits). Each file read is capped at 4 KiB, at most 64 zones and 16
supplies (CWE-400); numbers parsed strictly and absurd temperatures ignored (CWE-20); paths are fixed names under
the root (CWE-22, NIST SP 800-53 SI-10).

## 4. How to use it
```rust
let s = nexus_runtime::power_budget::current_scale();
let branches = s.allowed(8); // fewer when RAM, heat or battery are short
for r in &s.reasons { eprintln!("scaled down: {r}"); }
```

## 5. Dependencies
The Rust standard library and `serde` (workspace). On Windows two read-only functions of `kernel32`.

## 6. Limitations and known risks
- macOS readings are not built (`measured: false`). The Windows reading has a unit test, but no run on a Windows
  computer is archived yet (PC check FM-PC-XI-10).
- GPU/VRAM headroom is not read (GPU rule: no GPU probing without the owner's yes).

## 7. Troubleshooting
- Factor stays 1.0 on Linux: check `/sys/class/thermal` exists in the container; RAM is still read.

## 8. Test evidence
Domain XI rows CAP-1618..1621 and CAP-1623 (`grid_xi_power_*`): fake sysfs trees for ample, low-RAM, warm, hot,
discharging and charging machines give exactly the policy factor, and each topic runs exactly the allowed number
of real operations. Run folder listed in [fourth-mode-verification.md](fourth-mode-verification.md).

The opt-in server feature: `xiv_engine_backpressure_every_endpoint` in
[`2026-12-12_135018Z_fourth-mode-caps_c0ca68d`](../../HistoryTest/runs/2026-12-12_135018Z_fourth-mode-caps_c0ca68d/RUN.md).
