# Fourth mode Domain XII: GPU texture-to-tensor ingestion (CAP-470, XII topic 7, deep topic 4)

Added 2026-12-12 after the owner said yes to GPU work for these rows. All GPU code is opt-in and uses the
shared GPU safety rules (`docs/security/gpu-safety-rules.md`).

## 1. Overview

Desktop agents that look at the screen usually move every frame from GPU memory to the CPU, Base64-encode it,
decode it again and upload it back to the GPU. That costs tens of milliseconds per frame. This feature keeps
the frame on the GPU from texture to tensor. It uploads an image once into a WGPU texture. On the same device it
then builds:

1. a normalized CHW `f32` tensor in a storage buffer, and
2. SEG 6 patch embeddings: each 8x8 or 16x16 patch (x 3 channels) projected through a ternary {-1, 0, +1}
   matrix.

Nothing goes back to the host between the texture and the tensor. The results are read back only to prove
them, bit for bit, against an independent CPU reference.

**Lead's ruling 2026-12-12:** rows whose titles promise DMA-BUF (or DXGI shared-handle) import do NOT tick on
this WebGPU texture path. CAP-470, CAP-1638..1702 (step 8) and every CAP-13661..13860 cell (210 ids) stay open
with that reason: a true DMA-BUF fd import needs Linux and a Vulkan GPU (`VK_EXT_external_memory_dma_buf`).
wgpu 30 has no API for it, and the owner's Windows PC cannot verify it. Their tests still run on the PC as
engineering checks, with the ids moved to a "Related, NOT verified" line. Only the 32 column-16 cells of XII deep
topics 0-3 (CAP-12877+25n, n = 0..31) tick after the PC run.

**Update 2026-12-12 (later): true DMA-BUF import built.** `crates/nexus-runtime/src/fourth_mode_dmabuf.rs`
(Linux only, opt-in `NEXUS_GPU_CELLS=1`) imports a DMA-BUF fd into Vulkan memory through ash
(`VK_EXT_external_memory_dma_buf` + `VK_KHR_external_memory_fd`). The compute shader (WGSL compiled to SPIR-V by
naga, with `ReadZeroSkipWrite` bounds checks) reads the pixels in place and writes the tensor and SEG 6 embeddings,
proved bit-exact against the CPU. Safety follows the same rules: GPU lock, `check_submission`, a fence wait bounded
by 1.5 s (the device is leaked on purpose on timeout, never destroyed with work in flight), hardware devices only,
the fd's real size checked before import, and the fd closed on a failed import. Each id-claiming test has a Linux
DMA-BUF variant (`*_dmabuf_*`) that claims the 210 ids. The WebGPU variants keep them on a "Related" line. Software
Vulkan (llvmpipe) is allowed only with `NEXUS_DMABUF_ALLOW_SOFTWARE=1` for a developer self-check, and the CAP
tests refuse that switch. Cloud self-check on llvmpipe passed: run `2026-12-12_131510Z_fourth-mode-caps_a5048f0`. Evidence needs a Linux machine with a
hardware Vulkan GPU (FM-PC-XII-7). The Windows PC cannot run it.

Shader fix: the first PC run (2026-12-12_131236Z_gpu_001c0d2) found that `patch` is a reserved WGSL word. It is
renamed `psz`, and a cloud test (`shader_validates_without_a_gpu`) now validates the WGSL with naga.

The rows and their tests:

| Rows | What | Test file |
|---|---|---|
| CAP-470 | Zero-copy GPU texture-to-tensor sharing for SEG 6 patch projection | `crates/nexus-runtime/tests/fourth_mode_xii_xiii_profiles.rs` (`xii_cap470_gpu_texture_to_tensor`) |
| CAP-1638, 1646, 1654, 1662, 1670, 1678, 1686, 1694, 1702 | XII topic 7 with qualities 0-8 (binary frames, pre-execution gate, provenance, SLA, savepoints, telemetry, tenant isolation, canary, power budget) | same file, `xii_ext_t7_q0..q8_*` |
| CAP-12877+25n (40 ids, column 16 of XII deep topics 0-4) | WebGPU / Vulkan host-visible buffer co-execution | `crates/nexus-runtime/tests/fourth_mode_xii_xiii_deep.rs` (`xii_gpu_col16_*`) |
| CAP-13661..13860 except the column-16 cells | Deep topic 4 "ANSI 2D PTY grid, ELF/DWARF/PCAP & GPU ingestor" engines #1-8 x 24 harness columns | `crates/nexus-runtime/tests/fourth_mode_xii_xiii_deep.rs` (`xii_deep_t4_pty_gpu_copy1..8`) |

## 2. How it works

```mermaid
flowchart LR
  A[RGBA8 frame, host] -->|one write_texture| B[WGPU texture Rgba8Uint]
  B -->|pass 1: to_tensor| C[CHW f32 tensor, storage buffer]
  B -->|pass 2: embed_patches| D[SEG 6 patch embeddings, storage buffer]
  C & D -->|bounded readback, proof only| E[bit-exact compare with CPU reference]
```

- Module: `crates/nexus-runtime/src/fourth_mode_gpu_texture.rs`.
  - `TextureJob` holds the job (all integers, so a JSON round trip is exact).
  - `texture_to_tensor_gpu` runs the job on the GPU. `texture_to_tensor_cpu` is the reference.
  - `ingest` is the topic primitive: GPU run, then CPU proof, then a deterministic summary.
  - `verify_summary` is the gate's CPU-only re-derivation.
- Exactness by design: `tensor = f32(v - mean) * 2^scale_log2` and `embed = f32(Σ (v - mean)·w) * 2^embed_log2`
  with an integer accumulator (|Σ| < 2^24). Both are a single correctly rounded multiply, so GPU and CPU give
  identical bits. Any difference fails closed.
- Profile topic `ProfileTopic::XiiGpuTexture` is encyclopedia (12, 7) with frame kind 16. It sits in
  `GPU_TOPICS`, not `ALL_TOPICS`, so cloud loops never touch a GPU.
- Deep engine `WsDeepTopic::XiiPtyGpuIngestor` is (12, 4). Its records alternate `pty` (the existing PTY + ELF/DWARF
  + pcap primitive) and `gpu` (this module). Each copy #n uses its own frame width (32 + 16n) and embedding
  width (8 + 4n). It sits in `WS_DEEP_GPU_TOPICS`.

## 3. How it is secure

Threat model: the frame bytes and job fields are untrusted. The GPU is shared with the owner's display
(owner rule 2026-12-01). A buggy or hostile driver could return wrong data.

| Control | Standard |
|---|---|
| Opt-in only: no GPU call unless `NEXUS_GPU_CELLS=1` | Owner GPU rule; NIST CM-7 (least functionality) |
| `gpu_safety`: Vulkan/DX12/Metal only (never OpenGL), hardware adapters only, the process-wide GPU lock | GS-1, GS-2, GS-6; CWE-400 |
| One bounded submission per job (`check_submission`, ≤ 256 Mi multiply-adds, far below the 2 s TDR) and a bounded wait (`wait_for_map`, 1.5 s). On timeout the device is dropped | GS-3, GS-4; CWE-400, CWE-835 |
| Allow-listed job fields: sides 8..=1024 and multiples of the patch, patch 8/16, dim 1..=64, mean 0..=255, exponent ranges, exact frame length with checked math | CWE-20, CWE-131, CWE-190; ASVS V5.1 |
| `cancel()` / `resume()`: a cancelled job refuses before upload and before submit | NIST SC-5 |
| A GPU result that is not bit-identical to the CPU reference is a `Security` error. The gate re-derives the summary on the CPU | NIST SI-7; CWE-345 |
| Summaries carry no adapter name or timing (no host fingerprint in records) | CWE-200 |

## 4. How to use it

```bash
# Owner's PC (Windows), PowerShell. GPU work: owner said yes in the Domain XII thread on 2026-12-12.
$env:NEXUS_GPU_CELLS = "1"
# optional: $env:NEXUS_GPU_ADAPTER = "0"   (index into hardware adapters, or a name fragment such as "nvidia")
cargo test -p nexus-runtime --test fourth_mode_xii_xiii_profiles -- --include-ignored xii_cap470 xii_ext_t7
cargo test -p nexus-runtime --test fourth_mode_xii_xiii_deep -- --include-ignored xii_deep_t4
```

In code:

```rust
use nexus_runtime::fourth_mode_gpu_texture::*;
let job = TextureJob { w: 256, h: 256, patch: 16, dim: 64, mean: [128, 120, 110], scale_log2: -7, embed_log2: -10, weight_seed: 1 };
let (gpu, info) = texture_to_tensor_gpu(&job, &rgba)?;   // Err without NEXUS_GPU_CELLS=1
```

## 5. Dependencies

No new crates. It uses `wgpu` 30.0.2, `pollster` 0.3, `bytemuck`, `sha2` and `hex`, all already in
`crates/nexus-runtime/Cargo.toml`. CVE status follows the workspace audit (`cargo audit`). This change adds and
bumps nothing.

## 6. Limitations and known risks

- **No OS-surface import.** Linux DMA-BUF file descriptors and Windows DXGI shared handles are not imported:
  wgpu 30 has no portable API for them. The frame arrives by one host upload or as another WGPU texture. Rows
  whose wording needs true OS-surface import should be judged with this in mind. The tests' "Related, NOT
  verified" lines say so.
- Contract scale only: frames up to 1024x1024. No claim on per-frame latency at 4K.
- Column 16 (GPU co-execution, CAP-12877+25n, 40 ids) of the XII deep topics 0-4 is tested by `xii_gpu_col16_*`
  in `tests/fourth_mode_xii_xiii_deep.rs` on the shared `fourth_mode_gpu_coexec::check_gpu_coexec` (FM-PC-XII-5).

## 7. Troubleshooting

| Error | Fix |
|---|---|
| `GPU work is opt-in: set NEXUS_GPU_CELLS=1` | Set the variable (only with the owner's yes). |
| `no hardware GPU adapter` | Software rasterizers are never used. Check drivers, or pick one with `NEXUS_GPU_ADAPTER`. |
| `the GPU did not finish within 1500 ms` | The device was released on purpose. Close heavy GPU apps and re-run. Report the adapter. |
| `GPU result differs from the CPU reference` | Driver or hardware fault. Record the adapter and backend (printed by the CAP-470 test) and keep the run as `fail`. |

## 8. Test evidence

- Cloud: the GPU tests are `#[ignore]`d and tick nothing. The CPU-side unit tests (`fourth_mode_gpu_texture::tests`)
  and the unchanged XII/XIII suites run in the cloud. See the HistoryTest run linked in `docs/SECURITY-LOG.md`
  (2026-12-12).
- PC: FM-PC-XII-3 (CAP-470), FM-PC-XII-4 (topic 7 + deep topic 4) and FM-PC-XII-6 (exact commands) in
  `docs/qa/single-pc-pass-2026-12.md`.
