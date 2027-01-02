# Batch 633 — `NEXUS-UMFS-v1`, Opt-In `Heretic` CLI Adapter, 3-Axis Hardware Matrix & Credits

## Overview

Implements Phase 2 of [MASTER-32-VIDEO-SYNTHESIS-AND-NEXUS-PLAN-2026-12-31.md](https://github.com/Shatoshinakamoto/Nexus-Mono-Repo/blob/main/docs/research/MASTER-32-VIDEO-SYNTHESIS-AND-NEXUS-PLAN-2026-12-31.md) and the [Black-Hole Whitepaper](https://github.com/Shatoshinakamoto/Nexus-Mono-Repo/blob/main/docs/whitepapers/WHITEPAPER-BLACK-HOLE-PROBLEM-OF-LLMS-AND-DECENTRALIZED-STORAGE.md) with full parity against `nexus-p2p-network` `batch50` (`#863`):

- **`umfs_v1.rs`** — validates `nexus.umfs.v1` detached model-format sidecars (`tensors_only_no_pickle`, `tail_4k_nonzero`, `output_norm_check_ok`, `super_weights_preserved`, `modification_receipt`).
- **`heretic_adapter.rs`** — opt-in, default-first-when-consented arm's-length CLI descriptor and safe `argv` builder for `p-e-w/heretic` (**`AGPL-3.0-or-later`** — zero source code linked or copied), coexisting with clean-room Rust `direction_ablate.rs` (`ABLT-01..05`).
- **`hw_tier_matrix.rs`** — 3-axis placement across 20 PU classes × DDR3..6/HBM/SRAM × HDD/SSD/NVMe, rejecting HDD/SATA MoE streaming, isolating homogeneous `Dory 2.0` `loop-k-*` pools (`173 → 67 tok/s` fix), computing Smith Chart Möbius `Γ = (z - 1) / (z + 1)`, and exposing `BloodV2` `bv2-ir-v1` verified target names (`rust`, `c`, `go`, `ts`, `python`).
- **`CREDITS.md`** — adds full 2026-12-31 research wave & `BloodV2` attribution table.

## How it works

Four management-token-gated routes are mounted in `crates/nexus-runtime/src/server.rs` (`batch633_routes.rs`):

- `POST /v1/nexus/umfs/validate`
- `GET /v1/nexus/heretic/descriptor`
- `POST /v1/nexus/heretic/plan`
- `POST /v1/nexus/hw/evaluate-placement`

## How it is secure

- **Zero new dependencies & strict AGPL boundary:** Existing workspace crates only; `p-e-w/heretic` runs strictly as an external sandboxed CLI subprocess after explicit AGPL-3.0 + dual-use consent (`default_enabled: false`, `silent_download_allowed: false`).
- **Authentication, command safety & deserialization safety (`CWE-20`, `CWE-78`, `CWE-306`, `CWE-400`, `CWE-502`, `CWE-862`):** `GET /v1/nexus/heretic/descriptor` is in `MANAGEMENT_READ_EXACT`; all POST routes use `server.rs`'s default management gate and `deny_unknown_fields`; `build_heretic_argv` emits an allow-listed `argv` vector (no shell, no `..`); `umfs_v1` rejects pickle serialization and zero-tail/corrupted-norm models.
- **Compliance references:** NIST SP 800-53 (AC-3, CM-7, SC-5, SI-7, SI-10), OWASP ASVS L2 (V4.1, V5.1, V14.2).

## How to use it

Pass `NEXUS_MANAGEMENT_TOKEN` when calling `/v1/nexus/umfs/validate`, `/v1/nexus/heretic/descriptor`, `/v1/nexus/heretic/plan`, or `/v1/nexus/hw/evaluate-placement`.

## Dependencies

Existing workspace crates only: `std`, `serde`, `serde_json`, `thiserror`, `axum`, `tokio`.

## Limitations

- `heretic_adapter.rs` validates consent and builds safe `argv` without downloading or spawning external binaries automatically (`silent_download_allowed: false`).
- `umfs_v1.rs` validates sidecar manifests; cryptographic Ed25519 signature checks stay in `dynamic_pack_loader.rs` / `mpa_export_gate.rs`.

## Troubleshooting

- **`422 unsafe serialization format rejected`:** Convert legacy pickle checkpoints to `safetensors`/`GGUF` before registering a `nexus.umfs.v1` sidecar.
- **`422 explicit AGPL-3.0-or-later consent required`:** Show the AGPL-3.0 + dual-use banner or select clean-room `direction_ablate.rs`.
