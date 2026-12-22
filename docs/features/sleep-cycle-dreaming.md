# Sleep-cycle counterfactual dreaming (fourth mode CAP-410)

Added 2026-12-08. Code: `crates/nexus-runtime/src/dreaming.rs`; child entry in `crates/nexus-runtime/src/main.rs`
(`--dream-verify-v1`). Domain XI topic 6.

## 1. Overview
Idle hours are used to improve a micro-cell on the cases it still gets wrong. Only with the owner's opt-in,
only when the machine is idle, and every candidate is checked in a sandboxed process before it is kept.

## 2. How it works
```mermaid
flowchart TD
  g{"authorized? idle >= min_idle? no interactive request?"} -->|"no"| stop["report NotAuthorized / NotIdle / InteractiveBusy"]
  g -->|"yes"| r["replay: hardest episodes first"]
  r --> c["counterfactual variants: perturbed inputs, same targets"]
  c --> t["ternary step: sign of -gradient where |grad| >= mean, x scale"]
  t --> v["verifier child: --dream-verify-v1, empty env, rlimits, seccomp before parsing"]
  v -->|"hard loss down, canaries not worse"| k["append to .nxdelta overlay: weights + packed 1.58-bit step"]
  v -->|"else next smaller scale"| t
```
- Runs in the QoS `Dream` lane and calls `layer_boundary()` between phases, so chat preempts it.
- The step is stored twice in the hash-chained overlay: the updated f32 weights under the cell's tensor name
  (what loading reads) and `<cell>.dream.t158` = 4-byte scale + codes packed 5 trits per byte (1.6 bits/weight).
- `DreamStore` is the topic state: base cell, base digest, overlay, episodes; `check()` re-verifies all of it.
- Telemetry: `dreaming.cycle` progress events (one per verified scale; the accepted one has `done`).

## 3. How it is secure
| Threat | Control |
|---|---|
| Unwanted background work (CWE-862, NIST AC-3) | `authorized` defaults to false; idle and no-interactive gates |
| A candidate or its data attacking the host (CWE-250, NIST SC-39) | verifier is a separate process: fixed argv, empty env, rlimits (2 GiB AS, no file writes, 64 fds), CPU-parser seccomp filter installed before the JSON is parsed; the child proves the filter by failing to open a file, and the parent refuses any answer without that proof |
| Unenforceable sandbox (CWE-636) | on builds without the filter the parent refuses to spawn: nothing is consolidated |
| Tampered consolidations (NIST SI-7, CWE-345) | append-only hash-chained `.nxdelta` bound to the base digest |
| Resource exhaustion (CWE-400) | caps on cell size, episodes, variants, scales, wall time, request size (64 MiB), answer size (1 MiB); verifier timeout + kill |
| Bad numbers (CWE-20, CWE-682) | NaN/inf refused in cell, episodes, candidate and answers |

## 4. How to use it
```rust
use nexus_runtime::dreaming::*;
let mut store = DreamStore::new(cell, episodes)?;
let policy = DreamPolicy { authorized: true, ..Default::default() }; // owner opt-in
let report = store.dream(&canaries, &policy, nexus_runtime::idle_suspend::idle_for(), &SandboxVerifier::current_exe()?)?;
```

## 5. Dependencies
std, serde, sha2, hex (already in the crate). No new crates.

## 6. Limitations and known risks
- The cell is a linear micro-cell and the episodes are numeric (input, target) pairs; wiring `.nxdataset`
  episodes of full models into `DreamStore` is follow-up work.
- Windows/macOS: the verifier refuses to spawn (no seccomp); a Job Object + restricted token verifier is PC
  check FM-PC-XI-13.
- Step scales are fixed candidates, not a tuned optimizer.

## 7. Troubleshooting
- `verifier sandbox unavailable`: not Linux x86_64. `verifier ran without its sandbox`: the child could open a
  file; check that seccomp is available in the container. `NothingHard`: every episode already has ~0 loss.

## 8. Test evidence
`cap410_sleep_cycle_dreaming` and the topic 6 rows (`grid_xi_*sleep_cycle_dreaming`, CAP-1560, 1568, 1576,
1584, 1592, 1600, 1608, 1616, 1624) in `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`. Run folder
listed in [fourth-mode-verification.md](fourth-mode-verification.md).
