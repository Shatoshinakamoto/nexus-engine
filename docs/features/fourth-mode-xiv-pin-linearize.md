# Fourth mode Domain XIV: `slices/pin` and `convert/linearize-ssm` (grid endpoints 3 and 39)

Added 2026-12-12. These were the last two Domain XIV grid endpoints that did not exist as routes. Both are
management routes of the runtime (`nexus-runtime`), so every opt-in quality of the dev API layer
([quality layer](./fourth-mode-domain-xiv-quality-layer.md), [API shape](./fourth-mode-xiv-api-shape.md)) applies to them.

## 1. Overview

| Route | What it does |
|---|---|
| `POST /v1/nexus/slices/pin` | Locks selected 4 KiB Micro-Cell clusters of a model file in RAM (DRAM tier) so the OS cannot page them out, until they are unpinned or the process ends. Also lists and unpins. |
| `POST /v1/nexus/convert/linearize-ssm` | Distils the softmax attention layers of a Llama-style safetensors model into O(1)-state linear-attention blocks (Mamba-2 style decay) and writes the student parameters as a `.safetensors` delta, with a held-out fidelity report. |

## 2. How it works

### `slices/pin` (`crates/nexus-runtime/src/xiv_pin.rs`)

1. The body names a file in the models folder and inclusive cell ranges `[first, last]` (cell = 4096 bytes, the `.nxm`
   cell-major tile size).
2. Every range is checked against the file length; the total is checked against the byte cap.
3. Each cluster is mapped read-only (`memmap2`) and locked (`crates/nexus-runtime/src/xiv_pin_os.rs`):
   - **Unix**: `mlock`. If the OS refuses (RLIMIT_MEMLOCK), nothing is kept and the call answers `507 pin_limit`.
   - **Windows**: `VirtualLock`. Locked pages count against the process working-set minimum. If VirtualLock answers
     `ERROR_WORKING_SET_QUOTA`, the minimum (and the maximum, if needed) is raised once by the region size plus 64 KiB, and the
     lock is retried once. If either step fails, the raise is undone, nothing is kept, and the call answers `507 pin_limit`.
     Unpinning calls `VirtualUnlock` and gives the raise back.
4. The answer reports the SHA-256 of the pinned bytes and `resident_bytes`, measured with `mincore` (Unix) or
   `QueryWorkingSetEx` Valid bits (Windows).
5. A pin lives in a process-wide table; `{"action":"unpin","pin_id":..}` drops its maps, which unlocks them.
   `{"action":"list"}` lists pins and the total.

```mermaid
flowchart LR
  B[JSON body] --> V[validate id, file, ranges, cap]
  V --> M[mmap read-only per cluster]
  M --> L[mlock]
  L -->|refused| R[507, nothing kept]
  L --> H[SHA-256 + mincore]
  H --> T[pin table]
```

### `convert/linearize-ssm` (`crates/nexus-runtime/src/xiv_linearize.rs`)

For each selected layer and head:

1. **Calibration inputs**: seeded random token sequences, embedded with the model's `embed_tokens` and RMS-normalised
   with the layer's `input_layernorm`. This is exact for layer 0 and an approximation for deeper layers (it skips the
   earlier layers' residual updates).
2. **Teacher**: the layer's real attention (q/k/v projections, grouped-query heads, RoPE with `rope_theta`, causal
   softmax with 1/sqrt(head_dim)).
3. **Student**: the same q/k/v projections (re-used, as in Mamba-in-Llama), RoPE applied before a positive kernel feature
   map (`taylor2` = 1 + u + u²/2 by default, `taylor1`, or `elu1`), and the recurrent state
   `S_t = g·S_{t-1} + φ(k_t) v_tᵀ`, `z_t = g·z_{t-1} + φ(k_t)`, `y_t = S_tᵀ φ(q_t) / (z_t · φ(q_t))`.
   The state has a fixed size that does not grow with the sequence length.
4. **Distillation**: a grid over query temperature (8 values) × decay `g` (7 values) × output map (identity or ridge
   regression at 3 strengths) is scored by 4-fold cross-validated cosine to the teacher on the training sequences. The
   raw block (temperature 1, decay 1, identity) is kept unless a candidate beats it by more than 0.001. The winner is
   refitted on every training sequence.
5. **Report**: cosine to the teacher on the **held-out** sequences, which take no part in fitting or selection, per head
   and after the layer's `o_proj`, for the raw and the distilled block. The report also gives the memory: dense KV bytes
   per token versus the fixed state bytes, and the break-even length.
6. **Output**: `model.layers.{i}.ssm.decay` [H], `.ssm.query_temperature` [H] and `.ssm.out_map` [H, head_dim+1, head_dim],
   with metadata `format = nexus-linear-ssm/v1`. The q/k/v/o weights are not copied (the metadata says they are re-used
   from the source). The answer's `sha256` is the plain SHA-256 of the written file.

Measured on the test model (random Llama-style weights, hidden 16, 2 heads, head_dim 8, 2 layers, 12 training + 4
held-out sequences of 48 tokens): held-out layer cosine went from 0.637 to 0.753 (layer 0) and from 0.607 to 0.724 (layer 1).
With softer attention (q/k weights scaled 0.5), the raw block was already at 0.95 and distillation gave no reliable gain.
That result is why the cross-validated "keep the raw block" rule exists. A run on real model weights is listed below as
a follow-up.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Path traversal / symlink escape via `file`, `source`, `out` | Names are `[A-Za-z0-9._-]{1,128}` with no leading dot and are canonicalised strictly inside the models folder. `out` must not exist (including a dangling symlink). | CWE-22, CWE-59, CWE-73 |
| Memory exhaustion by pinning | Byte cap (`NEXUS_PIN_MAX_BYTES`, default 256 MiB, range 4 KiB .. 16 GiB; values outside it are ignored), ≤ 64 clusters per call, ≤ 256 pins. The OS RLIMIT_MEMLOCK still applies, and an mlock refusal keeps nothing. | CWE-400, NIST SC-5 |
| Out-of-range reads | Ranges are checked against the file length with checked arithmetic. Maps are read-only. | CWE-129, CWE-125 |
| GPU disruption | `tier: "vram"` answers 501. No GPU device is created. | GPU safety rule 2026-12-01 |
| CPU exhaustion by linearisation | hidden ≤ 8192, head_dim ≤ 256 (≤ 64 for `taylor2`), ≤ 64 layers, ≤ 16 × 128 calibration tokens, one linearisation at a time (`429` otherwise). | CWE-400 |
| Malformed model files | Every tensor shape is checked against `config.json` before use. Unknown body fields are refused (`deny_unknown_fields`). | CWE-20 |
| Unauthenticated use | Both are management routes (bearer token when configured). | CWE-306, NIST AC-3 |

## 4. How to use it

```bash
# Pin cells 0-1 and 4 of a model file (DRAM), list, unpin.
curl -s -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"pin_id":"law","file":"model.nxm","domain":"law","cells":[[0,1],[4,4]]}' http://127.0.0.1:11434/v1/nexus/slices/pin
curl -s -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"action":"list"}' http://127.0.0.1:11434/v1/nexus/slices/pin
curl -s -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"action":"unpin","pin_id":"law"}' http://127.0.0.1:11434/v1/nexus/slices/pin

# Linearise layers 0 and 1 of a HF folder in the models folder.
curl -s -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"source":"my-llama","out":"my-llama-ssm.safetensors","layers":[0,1],"calib_seqs":16,"seq_len":48,"seed":7}' \
  http://127.0.0.1:11434/v1/nexus/convert/linearize-ssm
```

Body fields of `linearize-ssm`: `source`, `out` (required), `layers` (default all, at most 64), `feature`
(`taylor2` | `taylor1` | `elu1`), `calib_seqs` (3..=16, default 8), `seq_len` (8..=128, default 32), `seed`, and `ridge`
(0 < r ≤ 10, default 0.01).

| Env var | Default | Effect |
|---|---|---|
| `NEXUS_PIN_MAX_BYTES` | 268435456 | Global cap on pinned bytes, or a size with its unit such as `512MiB` (4096 .. 17179869184; other values ignored). |

## 5. Dependencies

No new crate. Both routes use `memmap2` 0.9.12 (workspace), `libc` 0.2.191 (`mincore`), `sha2`, `serde_json`, and the
existing `nexus-ollama::SafetensorsModel` and `fourth_mode_assimilation::export_safetensors`. No dependency was added
and no version changed (Cargo.lock untouched), so no new CVE lookup was needed for this change.

## 6. Limitations & known risks

- The Windows path (`VirtualLock`) type-checks for `x86_64-pc-windows-gnu` in the cloud. It has not run on Windows yet: that
  is PC check FM-PC-XIV-PIN-1 (`cargo test -p nexus-runtime --test fourth_mode_xiv_layer xiv_grid_slices`). VRAM pinning is not built.
- Raising the working-set minimum needs the "Increase a process working set" right (granted to Users by default). Without it,
  large pins are refused with 507.
- Pins are per process and are not persisted. A restart unpins everything.
- Linearisation inputs for layers after 0 skip the earlier layers. A full-forward calibration is a follow-up.
- The fidelity measured so far comes from random-weight test models only. Gains on real models are not measured yet.
- `taylor2` state grows with head_dim² (≈ 4,161 × head_dim floats per head at head_dim 64), so it is capped at head_dim 64.

## 7. Troubleshooting

| Answer | Cause | Fix |
|---|---|---|
| `507 pin_limit` "the OS refused to lock" | RLIMIT_MEMLOCK is lower than the pin (Unix), or Windows refused the working-set raise or the lock | `ulimit -l` / systemd `LimitMEMLOCK=` on Unix; free RAM or pin fewer cells on Windows |
| `507 pin_limit` "would exceed the cap" | `NEXUS_PIN_MAX_BYTES` reached | Unpin, or raise the cap within range |
| `409 pin_exists` | `pin_id` already used | Unpin it first or choose another id |
| `409` on linearize | `out` already exists | Choose a new file name |
| `422` "missing tensor" | Not a Llama-style naming (`model.layers.{i}.self_attn.*`) | Only Llama-style HF folders are supported |
| `429` | Another linearisation is running | Retry later |

## 8. Test evidence

- `crates/nexus-runtime/tests/fourth_mode_xiv_layer.rs`: `xiv_grid_slices_pin_locks_cells_in_ram`, `xiv_grid_slices_pin_large_region_bounded` (32 MiB; exercises the Windows working-set raise),
  `xiv_grid_convert_linearize_ssm_distils_attention`. Both routes are also in `ENDPOINTS`, so every per-quality loop
  covers them.
- Unit tests: `xiv_linearize::tests::*`, `xiv_schemas::tests::every_runtime_route_has_a_closed_traced_schema`.
- Evidence run: `HistoryTest/runs/2026-12-12_150743Z_fourth-mode-caps_ea6744a` (pass: 28/28 layer tests, 3/3 unit, router_builds 1/1).
