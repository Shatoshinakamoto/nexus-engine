# Batch 632 — OpenLife Safety Invariants, StrideKV, Honest 4-Bucket KV Receipts, SmolSwarm Board & Light Media Packs

## Overview

Implements Phase 1 of [AUTONOMOUS-LONG-HORIZON-KV-SWARM-PLAN.md](https://github.com/Shatoshinakamoto/Nexus-Mono-Repo/blob/main/docs/standards/AUTONOMOUS-LONG-HORIZON-KV-SWARM-PLAN.md) with full Rust parity against `nexus-p2p-network` `batch49`:

- **OpenLife-safe autonomous agent invariants (`openlife_policy.rs`)** — 7 mandatory deny-by-default rules (`arXiv:2606.31046`): adaptive wake backoff (`CCR-5`), honest budget–policy alignment, outbound anti-slop rate caps, hard CAPTCHA refusal (`paused_needs_human`), unsolicited-token/memecoin quarantine excluded from spendable balance, quote-only agent-to-agent hiring escrow (`A-10`), and one-way-door human escalation.
- **Tiered KV helpers (`kv_tier_accounting.rs`)** — honest 4-bucket `HorizonKV` memory receipt validator (`ashhart/HKV`, MIT + `issues/1`: weights, SSM/linear state, active hot decode KV, cold SSD bytes), uniform `s=2` `StrideKV` batch-sync refresh planner (`iPPLab/StrideKV`, Apache-2.0; realistic `+34.4%–66.0%` vs. ShadowKV rather than headline `26×`), and Ollama MLX disk KV-cache configuration hints (`OLLAMA_KV_CACHE_DISK_TTL`, `OLLAMA_KV_CACHE_DISK_SIZE`).
- **SmolSwarm async shared message-board validator (`smolswarm_board.rs`)** — typed `PLAN`/`CLAIM`/`VERIFY`/`CHALLENGE`/`SYNTHESIZE`/`FINAL` validator requiring independent `VERIFY` actor ≠ `CLAIM` author and blocking `FINAL` while unresolved challenges remain.
- **Opt-in light media pack descriptors (`media_pack_descriptors.rs`)** — `stt-cohere-transcribe-2-nano` (568 MB, Apache-2.0), `tts-kanti-tiny-c99` (254 KB, Apache-2.0, requires `CMUDICT-LICENSE` + `NOTICE`), `video-wan22-sparkdiffusion-exp` (RTX Linux opt-in), and `spatial-bloodshot-study` (study-only macOS reference).

## How it works

Five management-token-gated routes are mounted in `crates/nexus-runtime/src/server.rs` (`batch632_routes.rs`):

- `POST /v1/nexus/openlife/evaluate`
- `POST /v1/nexus/kv/stride-plan`
- `POST /v1/nexus/kv/validate-receipt`
- `POST /v1/nexus/swarm/validate-board`
- `GET /v1/nexus/media-packs`

## How it is secure

- **Zero new dependencies:** Existing workspace crates only (`serde`, `serde_json`, `thiserror`, `axum`, `tokio`).
- **Deny-by-default & fail-closed (`CCR-2`, `CCR-5`, `CWE-754`, `CWE-770`):** OpenLife mode and all media packs default off with `silent_download_allowed: false`. CAPTCHAs always pause for a human (`paused_needs_human`); unsolicited tokens are quarantined out of spendable balances; auto-settlement stays blocked until ledger review.
- **Authentication & bounded validation (`CWE-20`, `CWE-190`, `CWE-306`, `CWE-400`, `CWE-862`):** `GET /v1/nexus/media-packs` is listed in `MANAGEMENT_READ_EXACT`; all POST routes use `server.rs`'s default management gate, `deny_unknown_fields`, and checked integer arithmetic (`checked_add` / `saturating_mul`).
- **Compliance references:** NIST SP 800-53 (AC-3, CM-7, SC-5, SI-10), OWASP ASVS L2 (V4.1, V5.1, V14.2).

## How to use it

Pass `NEXUS_MANAGEMENT_TOKEN` when calling `/v1/nexus/openlife/evaluate`, `/v1/nexus/kv/stride-plan`, `/v1/nexus/kv/validate-receipt`, `/v1/nexus/swarm/validate-board`, or `GET /v1/nexus/media-packs`.

## Dependencies

Existing workspace crates only: `std`, `serde`, `serde_json`, `thiserror`, `axum`, `tokio`.

## Limitations

- Policy evaluators and descriptors do not execute autonomous web actions, download media weights, or settle payments (`quote_only: true`, `silent_download_allowed: false`).
- `kv_tier_accounting.rs` validates memory receipts and batch-step schedules; live NVMe KV paging and GPU batch benchmarking belong to Phase 2/3.

## Troubleshooting

- **`422 active_hot_kv_bytes must be > 0`:** Include active decode KV slices alongside weights, linear/SSM state, and cold SSD bytes (`ashhart/HKV/issues/1`).
- **`422 VERIFY must be authored by an actor distinct from CLAIM author`:** Route verification to a separate peer/actor with a deterministic evidence hash.
