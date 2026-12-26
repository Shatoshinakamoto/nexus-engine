# Hardware proprioception vector p_hw (fourth mode CAP-407)

Added 2026-12-08. Code: `crates/nexus-runtime/src/proprioception.rs`. Domain XI topic 4.

## 1. Overview
The model's routing and stopping decisions normally ignore the machine. `p_hw` gives the decoder six live
readings of the host and lets them shrink work under pressure: a shorter prefetch horizon, fewer cells per
layer, an earlier `H_halt` exit and fewer ponder steps, every token.

## 2. How it works
```mermaid
flowchart LR
  hw[power_budget::Headroom + caller readings] --> v[ProprioVector, 6 readings]
  v --> p[pressures 0..1] --> e[fixed 64-D embedding]
  p --> m[Modulation: horizon_k, top_n, tau_exit, p_max]
  e -->|gain x embed added to 64-D query| r[HorizonRouter.predict]
  m --> r
  m --> d[ponder_decode_step per token]
```
- Readings: `free_ram_ratio`, `vram_pressure`, `nvme_fault_latency_ms`, `gpu_queue_depth`, `battery_watts`,
  `target_tok_s_error`. `from_headroom` fills RAM and battery from `power_budget`; a discharging battery with
  no wattage counts as 15 W.
- Pressures: 1 - free RAM, VRAM, latency / 50 ms, queue / 64, watts / 60 W, positive rate error (each capped at 1).
  Overall pressure = the largest one.
- Modulation (policy constants, not measured optima): horizon and cells x (1 - 0.75 p), at least 1;
  `tau_exit` - 0.3 p, not below 0.5; `p_max` x (1 - p). Work never rises above the base.
- `predict_with_proprio` applies it to the lookahead router and, for 64-D routers, adds `gain x embedding` to
  the query. `decode_with_proprio` reads `p_hw` from a callback before every token.
- `ProprioState::new` publishes a `proprioception.sample` telemetry event (value = pressure).

## 3. How it is secure
| Threat | Control |
|---|---|
| Faulty sensor steering decoding (CWE-20, CWE-682, NIST SP 800-53 SI-10) | every reading must be finite and in range; NaN/inf refused |
| Resource exhaustion (CWE-400) | modulation only reduces work; token count capped at 65,536 per call |
| Display disruption (GPU rule 2026-12-01) | never probes a GPU; VRAM and queue default to 0 |
| Information exposure (CWE-200) | telemetry carries the pressure number only |

## 4. How to use it
```rust
use nexus_runtime::proprioception::*;
let p = ProprioVector::live();
let (cells, m) = predict_with_proprio(&router, &hidden, layer, 8, 4, &p, 0.0)?;
let traces = decode_with_proprio(&stack, &cfg, &mut |_| ProprioVector::live(), &mut h, 16)?;
```

## 5. Dependencies
std and serde only (in-crate `power_budget`, `fourth_mode_core`, `fourth_mode_decode_controls`, `telemetry_bus`).

## 6. Limitations and known risks
- The 64-D embedding is a fixed random-feature map: no trained proprioception head ships yet, so the router
  injection gain defaults to 0. The policy modulation is always active.
- VRAM, NVMe latency, GPU queue and wattage must be passed in by the caller.
- RAM and battery are read on Linux and on Windows (`GlobalMemoryStatusEx`, `GetSystemPowerStatus`); any other system
  reads nothing. The Windows reading is built, but no run on a Windows computer is archived yet
  (PC check FM-PC-XI-10; see [power-budget.md](power-budget.md)).

## 7. Troubleshooting
- `proprioception: X must be finite and in ...`: a reading is out of range; check the sensor source.
- No slowdown under load: `pressure()` is the max of the six; check which reading you pass.

## 8. Test evidence
`cap407_proprioception_router_and_halting` and the topic 4 rows (`grid_xi_*proprioception_vector`, CAP-1558,
1566, 1574, 1582, 1590, 1598, 1606, 1614, 1622, 1630) in `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`.
Run folder listed in [fourth-mode-verification.md](fourth-mode-verification.md).
