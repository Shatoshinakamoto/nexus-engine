# Batch 634 & 635 — Octopus-SI-OS Grants/Storage Audit, `NTI-117` `model.yaml`, `NTI-111`/`144` Prompt Framing, `ALR-1` Schema, Whitepaper v5/v6 Economics & KV/UMFS/Heretic UI

## Overview
Batches 634 and 635 land clean-room runtime modules from `Octopus-SI-OS` (`947f799`, MIT), open `model.yaml` Draft 1.0 validation (`NTI-117`), anti-placeholder and post-compaction resume framing (`NTI-111`/`144`), the `ALR-1` Engine Protocol v1 JSON Schema, Whitepaper v5/v6 `black_hole_cost` / `fair_econ` / Smith Chart `|Gamma|` economics gates, and picker-first Desktop UI controls (`CCR-2`/`CCR-3`) in `KvUmfsConsentCard.tsx`.

## How it works
- `crates/nexus-runtime/src/octopus_grant_audit.rs`: deterministic recomputed grant narrowing and offline read-only symlink-refusing storage byte audit (`CCR-5`).
- `crates/nexus-runtime/src/open_model_yaml.rs`: validates open `model.yaml` Draft 1.0 metadata allowing Hugging Face references while flagging LM Studio Hub auto-fetch chains.
- `crates/nexus-runtime/src/prompt_framing.rs`: injects answer-only anti-placeholder directives and post-compaction resume framing (leaving LCB verbatim when `lcb_verbatim: true`).
- `crates/nexus-runtime/src/black_hole_cost.rs` & `fair_econ.rs` & `crates/nexus-weightpack/src/rans.rs`: cost break-even, fair-corridor economics, and Smith Chart `|Gamma|` helpers.
- `crates/nexus-runtime/src/batch634_routes.rs`: exposes management-gated routes (`POST /v1/nexus/grants/recompute`, `POST /v1/nexus/model-yaml/validate`, `POST /v1/nexus/prompts/frame`, `GET /v1/nexus/storage/audit-policy`, plus economics/consent endpoints).
- `claude-ui/src/components/KvUmfsConsentCard.tsx` (mounted in `views/Research.tsx`): names the planned `OLLAMA_KV_CACHE_DISK_*`, `Dory 2.0` `loop_k`, `NEXUS-UMFS-v1` check and `Heretic` controls. Since 2027-01-02 (`VID-1`) each is disabled and says "Not built yet", because no code reads them.
- `docs/specs/engine-protocol-v1.schema.json` (`ALR-1`) and `CITATIONS.md` mirror.

## How it is secure
- **CWE:** `CWE-20` (strict input validation), `CWE-59` (symlink/reparse refusal), `CWE-285` / `CWE-863` (grant narrowing & auth checks), `CWE-306` (management-gated routes), `CWE-400` (`50,000`-entry walk cap & `<=16 KiB` payloads), `CWE-918` (zero outbound network fetch).
- **OWASP:** `OWASP LLM01`, `OWASP ASVS L2 V4.1`, `V5.1`, `V14.2`.
- **NIST:** `NIST SP 800-53 AC-3`, `AC-6`, `CM-7`, `SI-10`.
- Zero linking or vendoring of `AGPL-3.0` `p-e-w/heretic` or non-commercial Samsung `LittleBit`.

## How to use it
- Query `GET /v1/nexus/storage/audit-policy` or post bounded JSON (`<=16 KiB`) to `/v1/nexus/grants/recompute`, `/v1/nexus/model-yaml/validate`, or `/v1/nexus/prompts/frame` with the management token.
- In the Desktop **Research** view the card is read-only: it lists what is not built.
- Local verification: `cargo test --locked -p nexus-runtime --lib batch634_routes` and `cargo test --locked -p nexus-weightpack`.

## Dependencies
- Existing workspace crates only (`serde`, `serde_json`, `axum`, `tokio`, `sha2`); zero new third-party dependencies.
- Clean-room design patterns adapted from `miuuyy/Octopus-SI-OS` (`MIT`, Copyright (c) 2026 Octopus contributors).

## Limitations
- `KvUmfsConsentCard.tsx` saves and applies nothing. No UMFS check runs because of it. The `OpenLife` card (`OpenLifeSafetyCard.tsx`) starts and stops no agent. The WaitDAG card shows only what `Sync` returns; adding timers from it is not built.
- `audit_storage_readonly` caps directory traversal at `50,000` entries (`truncated: true`) to maintain bounded `CCR-5` latency.

## Troubleshooting
- **401 Unauthorized on `/v1/nexus/*`:** provide the runtime management bearer token; loopback unauthenticated calls are denied by design.
- **Truncated storage audit:** narrow the root directory so fewer than `50,000` entries are scanned.
- **TypeScript `<Select>` errors:** ensure option lists pass the explicit `options` array prop and keep `<Callout>` free of inline `style`.
