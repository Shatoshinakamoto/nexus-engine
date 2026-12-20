# Fourth mode deep-grid column 16: GPU host-visible co-execution

Added 2026-12-12. Code: `crates/nexus-runtime/src/fourth_mode_gpu_coexec.rs`. Cells:
`crates/nexus-runtime/tests/fourth_mode_gpu_cells.rs` (Domains III, IV, V, IX, X, XI, XIII) and the tail of
`crates/nexus-proxy/tests/fourth_mode_vii_deep_grid.rs` (VII) and `fourth_mode_mcp_nx_deep_grid.rs` (VIII).
Domain XII's cells and the DMA-BUF profile rows are written by the Domain XII thread on the same module.

## 1. Overview
Every deep-grid cell has 25 quality columns; column 16 (ids ending `…877 + 25n`) is "WebGPU / Vulkan Host-Visible
Buffer Co-Execution". Until now it was the only column no check could tick, because it needs a real GPU. This page's
module is that check, written so the cloud can build it but only the owner's PC can pass it.

## 2. How it works
`check_gpu_coexec(engine, input)` runs the engine, then for the **input**, the engine's real **output** and its saved
**state**: uploads the bytes through a `MAP_WRITE` host-visible staging buffer (mapped at creation), copies to a storage
buffer, dispatches one bounded WGSL kernel (4 workgroups x 64 lanes, FNV-style fold, wrapping u32), copies the 256 lane
values to a `MAP_READ` buffer and reads them back. A CPU thread computes the same lanes at the same time
(`GpuIngestor::ingest`); GPU and CPU lanes must be equal. Then a one-bit flip of the output must change the GPU lanes
and a second engine run must give the same GPU lanes. The engine ends exactly as it began.

```mermaid
flowchart LR
  E[DeepEngine run/state] --> U[MAP_WRITE upload buffer] --> G[bounded WGSL digest] --> R[MAP_READ readback]
  E --> C[CPU thread digest]
  R --> Q{lanes equal?}
  C --> Q
```

## 3. How it is secure
Owner rule 2026-12-01 (GPU work must never disturb the display) and `docs/security/gpu-safety-rules.md`:
- Only `nexus_ternary_kernels::gpu_safety` creates instances, lists adapters, locks, caps and waits (GS-1..GS-6): no
  OpenGL, one job at a time, `check_submission`, 1.5 s bounded `wait_for_map` (below the Windows 2 s TDR), no
  `Maintain::Wait`, hardware adapters only.
- Consent gate: refuses unless `NEXUS_GPU_CELLS=1` (the owner's yes). `NEXUS_GPU_ADAPTER=<index|name part>` picks the
  adapter so the display GPU can be avoided (a number below the hardware adapter count is an index; any other value,
  such as `7900`, matches part of the adapter name, case-insensitive; since 2026-12-20); the kernel is a few microseconds of work either way.
- 4 MiB cap per buffer (CWE-400); `cancel()` stops new submissions; any GPU error or timeout drops the device (releases
  the GPU) and the next job opens a fresh one (CWE-835).
- A GPU/CPU mismatch fails closed (CWE-693). No secrets are logged; evidence text holds only sizes, adapter name, time.
- **No false ticks:** every cell test is `#[ignore]`d, so cloud and CI runs report `ignored`, which the evidence
  script never ticks. A run with `--ignored` and no hardware adapter fails; it never passes silently.

## 4. How to use it (PC only, after the owner's yes)
```
set NEXUS_GPU_CELLS=1
cargo test -p nexus-runtime --test fourth_mode_gpu_cells -- --ignored --test-threads=1
cargo test -p nexus-proxy --test fourth_mode_vii_deep_grid --test fourth_mode_mcp_nx_deep_grid -- --ignored --test-threads=1 gpu_coexec
```
Archive with `scripts/history_test.py` (machine pc), then `scripts/fourth_mode_cap_evidence.py --run <run>` ticks the ids.
Stop at once on any display event; `cancel()` is for in-process callers.

## 5. Dependencies
`wgpu` 30.0.2 and `pollster` 0.3 (already in nexus-runtime; wgpu 30 line shared with cubecl), `sha2`, `bytemuck`. No
new packages, so no new CVE surface; live advisory lookup not repeated for this change (see docs/qa/advisory-scan-log.md).

## 6. Limitations & known risks
- 360 ids (3 domains x 40 for III-V, plus VII, VIII, IX, X, XI, XIII at 40 each) stay open until the PC run passes.
- This is a host-visible copy path. wgpu cannot import a DMA-BUF file descriptor, so rows promising true zero-copy DMA-BUF
  import (CAP-470, CAP-1638..1702) are NOT satisfied by this module.
- wgpu cannot tell which adapter draws the screen; the work is tiny and bounded, and the owner can pick the adapter.

## 7. Troubleshooting
- `GPU co-execution needs the owner's yes`: set `NEXUS_GPU_CELLS=1`.
- `no hardware GPU adapter ...; listed: ...`: no adapter qualified or none matches `NEXUS_GPU_ADAPTER`. The `listed:` part
  says what each backend gave; software rasterizers are refused (GS-6). Run the FM-PC-GPU-0 listing diagnostic
  (docs/features/gpu-safety.md, Troubleshooting) and check the `NEXUS_GPU_ADAPTER` value.
- `the GPU did not finish within 1500 ms`: the device was dropped; rerun once, then report the adapter and driver.

## 8. Test evidence
Cloud: unit tests of the CPU reference and the consent/size refusal (`cargo test -p nexus-runtime --lib fourth_mode_gpu_coexec`).
Cloud run: [HistoryTest/runs/2026-12-12_123434Z_fourth-mode-gpu-col_250df00](../../HistoryTest/runs/2026-12-12_123434Z_fourth-mode-gpu-col_250df00) (2 unit tests pass, 45 cell tests ignored).
PC: pending, listed as FM-PC-GPU-1..3 in [qa/single-pc-pass-2026-12.md](../qa/single-pc-pass-2026-12.md).


- **Security Standards:** Enforces input/resource bounds (CWE-20, CWE-400) and least-privilege loopback execution (NIST SP 800-53 SI-10, OWASP ASVS L2).
