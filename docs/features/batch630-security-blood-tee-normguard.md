# Batch 630 — MCP Poisoning Canary Scan, MPA Export Gate, Off-Hours Anomaly Audit, Blood Contracts & Zeroed-Norm Guard

## Overview

Adds Rust runtime security, `anomalyco/blood` agent-loop, GPU TEE profile, and corrupted-blob detection controls matching `nexus-p2p-network` `batch46`/`batch47` and empirical findings from the `A:\OllamaModels` audit:

- **Zeroed `output_norm.weight` load-time guard (`crates/nexus-runtime/src/engine.rs`)** — fails fast with an explicit SHA-256 corruption diagnostic instead of emitting uniform `1/vocab_size` (`!!!!!!`) logits on zero-tailed blobs (reproduced on `A:\OllamaModels\blobs\sha256-74701a8c...`, where `21/47` blobs had zeroed tails).
- **MCP tool-output poisoning & canary scanner (`mcp_poison_canary.rs`)** — `OWASP Agentic LLM06` detector for prompt overrides, hidden Unicode bidi/zero-width runes, IMDS/shell cues, credential prefixes, and caller canary leaks with zero raw secret echo.
- **Multi-Party Authorization export gate (`mpa_export_gate.rs`)** — domain-separated (`NEXUS-MPA-EXPORT-V1`) `k-of-n` (`k >= 2`) Ed25519 verifier using `ring`, explicitly separating `weights`, `code`, `adapter`, and `trust_list`.
- **Off-hours / holiday credential-pivot & DLP evaluator (`anomaly_audit.rs`)** — metadata-only UTC risk scoring inspired by the December 24–25, 2026 Form 8-K incident pattern.
- **Static `needs`/`fails`/`provide` contracts & Ed25519 manifest check (`dynamic_pack_loader.rs`)** — denies unknown capabilities, refuses `net.none` conflicts, and verifies detached `NEXUS-PACK-MANIFEST-V1` signatures via `ring`.
- **Offline `llms.txt` sheets, affected-test DAG & content-addressed eval cache (`pack_llms_txt.rs`, `eval_cache.rs`)** — compact offline pack cheatsheets, minimal validation target mapping from `SPEC2PROJ` `owned_files`, and tenant-isolated SHA-256 result caching.
- **Confidential GPU TEE profile validator (`tee_profile.rs`)** — accepts H100/B200 CC configs with async staging + command batching and rejects the 30–40% synchronous bounce-buffer trap.

## How it works

Seven management-token-gated routes are mounted in `crates/nexus-runtime/src/server.rs` (`batch630_routes.rs`):

- `GET /v1/nexus/packs/llms-txt`
- `POST /v1/nexus/packs/validate-contract`
- `POST /v1/nexus/spec2proj/affected-tests`
- `POST /v1/nexus/security/mcp-poison-scan`
- `POST /v1/nexus/security/mpa-verify`
- `POST /v1/nexus/security/anomaly-eval`
- `POST /v1/nexus/tee/validate-profile`

## How it is secure

- **Zero new dependencies:** Reuses workspace-pinned `ring`, `sha2`, `hex`, `serde`, `serde_json`, `thiserror`, and `axum`.
- **Authentication & isolation (`CWE-306`, `CWE-639`):** Read route is listed in `MANAGEMENT_READ_EXACT`; all six POST routes are management-gated by default in `server.rs`. `eval_cache` keys bind tenant ID + domain tag + input bytes.
- **Cryptographic separation (`CWE-287`, `CWE-345`, `CWE-347`):** MPA requires `>= 2` distinct trusted signers and binds `asset_class` inside `NEXUS-MPA-EXPORT-V1` so a `code` signature cannot replay as `weights`.
- **Injection, secret-echo & bounds (`CWE-74`, `CWE-200`, `CWE-400`, `CWE-532`, `CWE-754`):** Canaries/secrets are redacted before preview output; event batches (`1,024`), tool outputs (`256 KiB`), and cache payloads (`64 KiB`) are bounded; zeroed `output_norm.weight` tensors fail fast at load time.
- **Compliance references:** NIST SP 800-53 (AC-3, CM-7, SI-3, SI-4, SI-10, SC-8), OWASP ASVS L2 (V4.1, V5.1, V14.2), OWASP Agentic LLM06.

## How to use it

Invoke the management-authenticated endpoints listed above on `nexus-runtime` (e.g., `POST /v1/nexus/security/mcp-poison-scan` with `{ tool_name, output, canaries }`, `POST /v1/nexus/security/mpa-verify` with quorum signatures, or `GET /v1/nexus/packs/llms-txt?pack_id=pack-polyglot-dev`). Corrupted GGUF/Ollama blobs with zeroed `output_norm.weight` now fail immediately during model load with a remediation hint.

## Dependencies

Existing workspace crates only: `std`, `ring`, `sha2`, `hex`, `serde`, `serde_json`, `thiserror`, `axum`, `tokio`.

## Limitations

- `pack_llms_txt.rs` ships compact offline sheets for four core packs (`pack-polyglot-dev`, `pack-cad-3dprint`, `pack-gamedev-ue5`, `pack-security-audit`); remaining packs can be added in follow-up batches.
- `tee_profile.rs` validates configuration intent; real hardware attestation requires an H100/B200 CC host (`requires_hardware_verify: true`).
- `zeroed output_norm.weight` catches zero-tailed/corrupted final norms in O(hidden_size) time without hashing multi-GB blobs on every startup.

## Troubleshooting

- **`output_norm.weight is all zeros or non-finite`:** The model blob on disk is corrupted or truncated (common after interrupted downloads). Verify its SHA-256 checksum and re-download.
- **`manifest signature mismatch`:** Ensure the detached Ed25519 signature covers `NEXUS-PACK-MANIFEST-V1\n` concatenated with the exact raw manifest bytes.
- **`accepted: false` (`tee/validate-profile`):** Enable `async_staging` and set `sync_bounce_buffers: false`.
