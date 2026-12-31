# Batch 634 — Octopus-SI-OS Grants/Storage Audit, `NTI-117` `model.yaml`, `NTI-111`/`144` Prompt Framing, `ALR-1` Schema & KV/UMFS/Heretic UI

## 1. Scope & Roadmap Items
- `Octopus-SI-OS` (`947f799`, MIT) clean-room runtime modules (`crates/nexus-runtime/src/octopus_grant_audit.rs`): deterministic recomputed grant narrowing + offline read-only symlink-refusing storage byte audit (`CCR-5`, `CWE-59`).
- `NTI-117` (`crates/nexus-runtime/src/open_model_yaml.rs`): open `model.yaml` Draft 1.0 validator allowing Hugging Face metadata while reporting/blocking LM Studio Hub auto-fetch chains.
- `NTI-111` & `NTI-144` (`crates/nexus-runtime/src/prompt_framing.rs`): answer-only anti-placeholder directive & post-compaction resume framing (leaving LCB verbatim when `lcb_verbatim: true`).
- `ALR-1` (`docs/specs/engine-protocol-v1.schema.json`): Engine Protocol v1 JSON Schema.
- `CCR-2`/`CCR-3` Desktop UI (`claude-ui/src/components/KvUmfsConsentCard.tsx`, mounted in `views/Research.tsx`): picker-first controls for `OLLAMA_KV_CACHE_DISK_TTL`, `OLLAMA_KV_CACHE_DISK_SIZE`, `Dory 2.0` `loop_k` pool isolation, `NEXUS-UMFS-v1` check toggle, and opt-in `AGPL-3.0` `Heretic` CLI consent banner (default unchecked).
- `CITATIONS.md`: repository bibliography linking `Nexus-Mono-Repo/CITATIONS.md`.

## 2. HTTP Routes (`crates/nexus-runtime/src/batch634_routes.rs`)
- `POST /v1/nexus/grants/recompute`
- `POST /v1/nexus/model-yaml/validate`
- `POST /v1/nexus/prompts/frame`
- `GET /v1/nexus/storage/audit-policy`

## 3. Security & Compliance
- **CWE:** `CWE-20`, `CWE-59` (symlink refusal), `CWE-285`, `CWE-306`, `CWE-400`, `CWE-863`, `CWE-918` (zero outbound network fetch).
- **OWASP:** `OWASP LLM01` / `OWASP ASVS L2 V4.1`, `V5.1`, `V14.2`.
- **NIST:** `NIST SP 800-53 AC-3`, `AC-6`, `CM-7`, `SI-10`.

## 4. Verification
- Local Rust tests (`octopus_grant_audit` `2/2`, `open_model_yaml` `1/1`, `prompt_framing` `1/1`, `batch634_routes` `1/1`).
- Zero links/vendors against `AGPL-3.0` `p-e-w/heretic` or non-commercial Samsung `LittleBit`.

## 5. Known Limits
- `KvUmfsConsentCard.tsx` stages config previews only until backend persistence routes are connected.
- `audit_storage_readonly` caps walks at `50,000` entries (`truncated: true`) to satisfy `CCR-5` bounded latency.

## 6. Dependencies & Attribution
- Clean-room patterns from `miuuyy/Octopus-SI-OS` (`MIT`, Copyright (c) 2026 Octopus contributors).

## 7. Follow-Ups
- Wire live `KvUmfsConsentCard` apply/read endpoints after `batch633` (`#632`) merges.
