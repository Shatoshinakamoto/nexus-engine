# Batch 631 — 10/10 Offline `llms.txt`, Opt-In Blood/FTLC Toolchains, Anti-Goodhart Gate & Rattle Contracts

## Overview

Implements Phase 1 of the Blood + FTLC agent workflow standard alongside full `10/10` starter-pack parity with `nexus-p2p-network` `batch47`/`batch48`:

- **10/10 Offline `llms.txt` sheets (`pack_llms_txt.rs`)** — completes embedded version-pinned cheatsheets for all 10 domain starter packs (`pack-polyglot-dev` through `pack-ml-finetune`), unit-tested against `default_domain_packs()`.
- **Opt-in Blood & FTLC toolchain catalog (`toolchain_catalog.rs`)** — 7 curated deny-by-default (`default_enabled: false`, `silent_download_allowed: false`) descriptors with a hard dual-compiler release gate (`check_release_compiler`) blocking `ftlc-dev-check` and `blood-check-exp` from production release slots.
- **Anti-Goodhart shadow-parity promotion gate (`anti_goodhart.rs`)** — enforces real-traffic shadow parity, minimum sample count, and independent review before promoting agent changes (Anthropic Python→Rust migration lesson: `98%` synthetic vs. `6.5%` real traffic).
- **Rattle-style leaf contract validator (`rattle_contract.rs`)** — verifies `requires`/`ensures` pre/post-conditions and witness references without executing arbitrary code.
- **Desktop UI picker upgrade (`WaitPackSpecCard.tsx`)** — adds an opt-in toolchain selector (`CCR-2`/`CCR-3`) with `dev-check only` / `Experimental on Windows` badges and links directly to each pack's offline `llms.txt` endpoint.

## How it works

Four management-token-gated routes are mounted in `crates/nexus-runtime/src/server.rs` (`batch631_routes.rs`):

- `GET /v1/nexus/toolchains`
- `POST /v1/nexus/toolchains/check-release`
- `POST /v1/nexus/bench/anti-goodhart-gate`
- `POST /v1/nexus/rattle/validate-contract`

## How it is secure

- **Zero new dependencies:** Uses existing workspace crates (`serde`, `serde_json`, `thiserror`, `axum`, `tokio`).
- **Deny-by-default & dual-compiler safety (`CCR-2`, `CWE-754`):** Every toolchain starts disabled with `silent_download_allowed: false`. `ftlc-dev-check` and `blood-check-exp` return `422` (`ReleaseBlocked`) if requested for production release builds.
- **Authentication & strict validation (`CWE-20`, `CWE-22`, `CWE-306`, `CWE-400`):** `GET /v1/nexus/toolchains` is listed in `MANAGEMENT_READ_EXACT`; all POST routes use `server.rs`'s default management gate and `deny_unknown_fields`, rejecting basis points `> 10,000` and traversal segments (`..`) in contract paths.
- **Compliance references:** NIST SP 800-53 (AC-3, CM-7, SA-11, SI-10), OWASP ASVS L2 (V4.1, V5.1, V14.2).

## How to use it

Query `GET /v1/nexus/toolchains` or `GET /v1/nexus/packs/llms-txt?pack_id=pack-ml-finetune` with `NEXUS_MANAGEMENT_TOKEN`, invoke `POST /v1/nexus/toolchains/check-release` before signing release artifacts, gate agent promotions via `POST /v1/nexus/bench/anti-goodhart-gate`, or pick toolchains visually in **Research → WaitPackSpecCard**.

## Dependencies

Existing workspace crates only: `std`, `serde`, `serde_json`, `thiserror`, `axum`, `tokio`.

## Limitations

- `toolchain_catalog.rs` provides policy descriptors and release-slot validation; it does not download or bundle external compiler binaries automatically (`silent_download_allowed: false`).
- `anti_goodhart.rs` evaluates caller-supplied basis-point telemetry; real shadow-traffic collection stays in the caller's canary/benchmark harness.

## Troubleshooting

- **`422 ReleaseBlocked` on `ftlc-dev-check` or `blood-check-exp`:** Keep FTLC/Blood strictly for inner edit-check-fix loops; pass `clang-gcc-msvc` or `rust-cargo` for production release artifacts.
- **`goodhart_divergence_synthetic_vs_real`:** Collect real-traffic / shadow parity samples (`>= 20`, `>= 95.00%` parity) and complete independent review before promotion.
