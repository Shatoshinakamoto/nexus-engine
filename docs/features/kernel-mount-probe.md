# Kernel mount probe (fourth mode CAP-436)

Added 2026-12-07. Code: `crates/nexus-ternary-kernels/src/mount_probe.rs`, wired into
`NexusEngine::from_nexus_file` and `NexusEngine::with_gpu_q8` (`crates/nexus-runtime/src/engine.rs`,
`gpu_inference.rs`).

## 1. Overview
Silent hardware or driver faults (a broken SIMD unit, a bad compiler build, a buggy GPU driver) can make
the math kernels return wrong numbers without crashing. Every model mount now runs a small known-answer
test through the kernels the process will really use. A wrong answer switches the process to the
verified scalar kernels, or refuses the mount if even those are wrong.

## 2. How it works
```mermaid
flowchart LR
  M[model mount] --> P[probe: dot, ternary, Q8_0, F16 known answers]
  P -->|all bits equal| OK[mount, SIMD path]
  P -->|SIMD mismatch| F[distrust SIMD for the process] --> S[probe scalar]
  S -->|equal| OK2[mount, scalar path]
  S -->|mismatch| X[refuse mount]
  G[with_gpu_q8] --> GP[Q8 known answers on the GPU adapter]
  GP -->|mismatch or error| CPU[tensor stays on CPU kernels]
```
- Inputs come from a fixed SplitMix64 stream: activations are integers in [-127, 127] (each 32-block
  starts with 127), Q8 quants in [-127, 127] with scale 0.5, F16 weights in [-8, 8], ternary scales are
  powers of two. Every partial sum is an exact f32 integer, so SIMD lanes, FMA, reassociation and the
  opt-in int8 mode must all give the same bits. A difference is a fault, never rounding.
- The expected answers are computed in integer arithmetic, and their SHA-256 is pinned in
  `REFERENCE_SHA256`; the probe checks the pin first.
- Kernels probed: `dot_f32_dispatch`, `matmul_grouped_ternary_dispatch`, `ops::matvec_q8_0` (includes the
  RTM-5 fast kernels) and `ops::matvec_f16`, with odd lengths so SIMD tails run too.
- The trust flag (`mount_probe::simd_trusted`) is read by every SIMD dispatch site in the crate
  (`simd.rs`, `block_sparse.rs`, `ops.rs` Q4_0, `kquant.rs`, `fast_kernels.rs`). Once cleared it stays
  cleared until the process restarts.
- Self-benchmark: the report records the probe's wall time (`elapsed_us`). Measured in the cloud
  evidence run: median 96 us on AVX2 in a debug build, inside the 1 ms budget.
- GPU: `with_gpu_q8` runs the Q8 vectors through `PreparedQ8Matvec` on the adapter the operator chose
  (8 x 64, one bounded job). On a wrong answer, error or driver panic the tensor is not offloaded and
  `NexusEngine::gpu_q8_probe_failure()` gives the reason.

## 3. How it is secure
| Threat | Control | Reference |
|---|---|---|
| Faulty SIMD unit / miscompiled kernel returns wrong numbers | known-answer test at mount, fallback to scalar | NIST SP 800-53 SI-6, SI-7 |
| Scalar path also broken | mount refused (fail closed) | NIST SC-24, CWE-754 |
| Corrupted probe reference approving a bad kernel | pinned SHA-256 of the expected answers | NIST SI-7 |
| GPU driver bug | GPU Q8 probe before offload; panics caught | GPU safety rules GS-2/GS-3 |
| Silent fallback | one fixed-format log line + report fields | NIST AU-2, AU-3 |

The probe creates no GPU device by itself; the GPU check runs only after the operator enabled GPU offload
for that adapter (`docs/security/gpu-safety-rules.md`).

## 4. How to use it
Nothing to configure: every `NexusEngine::load` runs it. Read `engine.mount_probe()` for the report
(`verdict`: `passed | fell_back_to_scalar | failed`, `path_before`, `path_after`, `mismatches`,
`elapsed_us`).

## 5. Dependencies
`sha2` 0.10 (workspace pin, RustCrypto) added to `nexus-ternary-kernels`; already used across the
workspace. OSV check 2026-12-07: no advisories for `sha2` 0.10.x.

## 6. Limitations & known risks
- The probe covers dot, grouped ternary, Q8_0 and F16; Q4_0, K-quant and block-sparse kernels have no
  vectors of their own, but a fallback switches them to their portable paths too.
- A fault that appears only for other inputs (e.g. thermal, specific addresses) can pass the probe.
- The GPU probe on a real adapter is a PC check (FM-PC-XI-4); the cloud test judges the closure only.

## 7. Troubleshooting
- `kernel self-test failed on this machine`: even the scalar kernels gave wrong answers. Check the CPU
  and memory (memory test) before trusting any output on this machine.
- Log line `[nexus-kernels] self-test before a model is mounted: kernels [...] returned wrong known answers`: the process now runs
  slower scalar kernels; restart after fixing the cause.

## 8. Test evidence
`cap436_mount_probe_known_answers_and_scalar_fallback` in run [`2026-12-07_224927Z_fourth-mode-caps_d732770`](../../HistoryTest/runs/2026-12-07_224927Z_fourth-mode-caps_d732770/RUN.md), in
`crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`; run folder listed in
[fourth-mode-verification.md](fourth-mode-verification.md).
