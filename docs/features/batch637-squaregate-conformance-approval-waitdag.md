# Batch 637 + Batch 638: 4-Corner Square Gate, ALR-1/4/8, NTI-69/53/99/108/125/150/151/154, NFL-3/7, UNX-QA-12 & WAIT-03..06 WaitDAG

## 1. Overview

Batch 637 adds five deterministic, bounded-input evaluators and their management-token-gated Axum HTTP routes (`crates/nexus-runtime/src/batch637_routes.rs`) to `nexus-runtime`, and Batch 638 stacks four additional cohesive modules onto the same bounded route family (`<= 16 KiB`):

- **`square_gate.rs`**: 4-Corner Speed / Accuracy / Usage / Hardware-Floor & Anti-Bloat evaluator (`evaluate_square_gate`) with `Verdict::{DefaultOn, OptInSwitchable, ExternalSidecar, Reject}`.
- **`engine_conformance.rs`**: `ALR-4` pure-Rust Engine Protocol v1 validator (`validate_engine_conformance`).
- **`approval_surface_audit.rs`**: `NTI-69` raw-action-first auditor (`audit_approval_surface`) enforcing `OWASP LLM01` prompt-injection defenses.
- **`diff_explain_outline.rs`**: `NTI-53` / `NTI-108` dependency-ordered `checked / reached / assumed / unexplained` symbol outline (`build_diff_explain_outline`).
- **`wait_dag_scheduler.rs`**: `WAIT-03..06`, `RTM-15`, and `SWP-17` non-interrupting sibling-branch selector (`select_next_sibling_branch`) plus multi-timer (`<= 32` timers, `<= 900 s` cap) parallel workflow planner (`plan_parallel_wait_workflow`) with Little's Law (`L = lambda * W`) station WIP sizing via `workflow_stations::plan_pipeline`, P2P map-merge ready-set selection, and portable `nexus.wait_state.v1` snapshot envelope validation (`validate_wait_state_envelope`).
- **`external_model_audit.rs`** (`batch638`): `NFL-3` / `NFL-7` external model layout discovery and `CWE-22`/`CWE-59`/`CWE-918` root containment across `.nexus` v1, `.gguf`, `.safetensors`, `.onnx`, Ollama (`manifests/` + `blobs/sha256-*`), and LM Studio (`<publisher>/<model>/<file>.gguf`), non-LLM asset directory exclusion, and `UNX-QA-12` task-level conversion-fidelity gate (weight cosine is diagnostic only; refuses silent commit below threshold without an explicit acceptance record).
- **`engine_info_and_catalog.rs`** (`batch638`): `GET /v1/nexus/engine/info` (`ALR-1` Engine Protocol v1 descriptor matching `docs/specs/engine-protocol-v1.schema.json`), `ALR-8` `"native"` vs `"alternative"` benchmark matrix tagger, `NTI-99` Gemini `/v1beta/models/*:generateContent` / `:streamGenerateContent` pure request/response translator, and `NTI-125` OpenRouter open-weight catalog validator (HTTPS host allow-list).
- **`frontmatter_and_screen_helpers.rs`** (`batch638`): `NTI-150` / `NTI-154` language-aware switchable broad-screen evaluator delegating to `media_minor_detector` (eliminates English `"kind"` + `"explicitly"` and Spanish ordinal `sexto`/`sexta`/`sextet` false flags while keeping `MinorSexualCore` immutable), plus `NTI-151` general shape-based honorific stripping and company-excluding invoice/memo signer grounding delegating to `front_matter` / `front_matter_signers`.

## How it works

- **Non-Collapsing 4-Corner Gate (`NBS-12`, `Black-Hole v7.1`, `FLM-05`, `ACC`)**: `evaluate_square_gate` evaluates Speed (`speed_ratio >= 1.0`), Accuracy (`accuracy_delta >= 0.0`), Usage (`usage_viable`), and Hardware-Floor (`remaining_ram >= 1 GiB` and `stock_flow_sustainable`) independently without collapsing them into a single scalar. `FourBucketKvBytes` accounts for `weights_bytes`, `ssm_linear_state_bytes`, `hot_decode_kv_bytes`, and `cold_ssd_bytes`.
- **Engine Protocol v1 (`ALR-1`, `ALR-4`, `ALR-8`)**: `validate_engine_conformance` verifies `protocol_version` (`1.0` / `v1`), bounded ASCII `engine_id`, 1..=32 valid capabilities, `max_context_tokens > 0`, `supports_health_ping`, and `deterministic_errors`; `build_native_engine_info` emits the static zero-side-effect (`CCR-1` GPU-safe) `engine_info` descriptor; `tag_benchmark_matrix_entry` tags canonical native engines `"native"` and external engines `"alternative"`.
- **Raw-Action-First Approval (`NTI-69`, `OWASP LLM01`)**: `audit_approval_surface` verifies that `raw_action` and every `argv` entry appear in `rendered_surface` strictly before any `(model-written summary)` label.
- **Dependency-Ordered Symbol Outline (`NTI-53` / `NTI-108`)**: `build_diff_explain_outline` uses deterministic Kahn topological sort over `BTreeMap` to order symbols by dependencies, count `checked/reached/assumed/unexplained` buckets, and fail closed on cycles.
- **Non-Interrupting WaitDAG & Little's Law (`WAIT-03..06`, `RTM-15`, `SWP-17`, `CCR-1`)**: `select_next_sibling_branch` and `plan_parallel_wait_workflow` enforce `<= 900 s` per timer, up to `32` parallel timers per session, skip interrupting subtasks, size station WIP via Little's Law (`L = lambda * W`), select ready DAG routes and P2P map-merge subtasks so LLM generation never stalls, and emit/validate `nexus.wait_state.v1` JSON snapshot envelopes.
- **External Model Containment & Fidelity (`NFL-3`, `NFL-7`, `UNX-QA-12`)**: `validate_raw_model_path` rejects traversal, NUL/control bytes, percent-encoded escapes, NTFS ADS colons, drive/root-relative Windows paths, and UNC/device paths (`\\?\`, `\\.\`, `\\server\`) purely from text before filesystem access. `audit_external_model_entry` and `discover_external_models` enforce canonical root containment (`CWE-59`) and exclude non-LLM asset directories (`images`, `audio`, `videos`, `documents`, `node_modules`, etc.). `evaluate_conversion_fidelity` gates commits strictly on task metrics rather than diagnostic weight cosine similarity.
- **Gemini Translator & OpenRouter Validator (`NTI-99`, `NTI-125`)**: `gemini_to_openai_request` and `openai_to_gemini_response` perform pure shape translation with strict model-ID and parameter bounds; `validate_openrouter_catalog` enforces HTTPS-only allow-listed open-weight hosts.
- **Broad Screen & Signer Grounding (`NTI-150`, `NTI-151`, `NTI-154`)**: `evaluate_text_safety_screen` always executes immutable `core_hit` before checking the switchable `MinorSexualContext` broad screen. `ground_invoice_memo_signers` strips titles by shape (`cut_title_marks`, `cut_lower_case_front`) plus `strip_honorific`, excludes company/invoice issuer entities, and verifies grounded spans in `document_markdown`.

## How it is secure

- **CWE-20 (Input Validation)**: Strict charset, non-empty IDs, finite float checks, `<= 900 s` timer cap, `<= 32` parallel timers, and cycle detection.
- **CWE-22 / CWE-59 / CWE-918 (Path Traversal, Symlink Escape & UNC Leak)**: Pure-text rejection prior to filesystem calls plus canonical root containment for filesystem checks; HTTPS host allow-list for OpenRouter open-weight links.
- **CWE-306 (Management Gate)**: All Batch 637/638 routes sit behind the `NEXUS_MANAGEMENT_TOKEN` management-route guard in `crates/nexus-runtime/src/server.rs` (including `GET /v1/nexus/engine/info` in `MANAGEMENT_READ_EXACT`).
- **CWE-400 (Resource Bounds)**: `16 KiB` (`MAX_BATCH637_BODY_BYTES`) request body cap, `64 KiB` approval surface cap, `512` symbol/catalog cap, `128` branch/subtask/Gemini-content cap, `32` capability/timer cap, `16 KiB` screen/doc cap, `6` scan depth cap, and `2000` discovered model cap.
- **OWASP LLM01 / LLM09**: `approval_surface_audit.rs` enforces raw-action-first ordering; `frontmatter_and_screen_helpers.rs` keeps signer names grounded in document text.
- **NIST SP 800-53 SC-24 (Fail Closed)**: `MinorSexualCore` is strictly immutable and always runs regardless of `broad_screen_enabled`.

## How to use it

All routes are registered in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, management-gated, `<= 16 KiB` body cap on writes):

- `POST /v1/nexus/square-gate/evaluate` -> `handle_square_gate_evaluate`
- `POST /v1/nexus/engine/conformance` -> `handle_engine_conformance`
- `POST /v1/nexus/approval-surface/audit` -> `handle_approval_surface_audit`
- `POST /v1/nexus/diff-explain/outline` -> `handle_diff_explain_outline`
- `POST /v1/nexus/wait-dag/select` -> `handle_wait_dag_select`
- `POST /v1/nexus/external-models/audit` -> `handle_external_model_audit`
- `POST /v1/nexus/conversion-fidelity/evaluate` -> `handle_conversion_fidelity_evaluate`
- `POST /v1/nexus/wait-dag/plan` -> `handle_wait_dag_plan`
- `POST /v1/nexus/wait-dag/validate-state` -> `handle_wait_dag_validate_state`
- `GET /v1/nexus/engine/info` -> `handle_engine_info`
- `POST /v1/nexus/engine/benchmark-tag` -> `handle_benchmark_matrix_tag`
- `POST /v1/nexus/gemini/translate` -> `handle_gemini_translate`
- `POST /v1/nexus/openrouter/validate-catalog` -> `handle_openrouter_validate_catalog`
- `POST /v1/nexus/safety/broad-screen-eval` -> `handle_broad_screen_eval`
- `POST /v1/nexus/frontmatter/ground-signers` -> `handle_frontmatter_ground_signers`

## Dependencies

Existing workspace crates only: `std`, `serde`, `serde_json`, `axum`, `tokio`, `thiserror`, `sha2`, `hex`, and existing `nexus-runtime` modules (`workflow_stations`, `media_minor_detector`, `front_matter`, `front_matter_signers`).

## Limitations

- Evaluators are deterministic, bounded, and offline-first; they never auto-download models or modify files outside allow-listed roots.
- Weight cosine similarity in `UNX-QA-12` is diagnostic only and never substitutes for task-level fidelity checks.
- `GET /v1/nexus/engine/info` returns a static descriptor without touching GPU hardware (`CCR-1`).

## Troubleshooting

- **`413 Payload Too Large`:** Request JSON exceeded `MAX_BATCH637_BODY_BYTES` (`16 KiB`); trim inputs or split large batches.
- **`401 Unauthorized`:** Supply the `NEXUS_MANAGEMENT_TOKEN` header on management routes.
- **External model audit refusal:** Verify paths are absolute, contain no `..`, `%2e%2e`, ADS colons, NUL bytes, or UNC/device prefixes (`\\?\`, `\\.\`, `\\host\`).
- **`T1-F20-02` / `NIST` / `OWASP`:** All security controls reference `CWE-20`, `CWE-22`, `CWE-59`, `CWE-306`, `CWE-400`, `CWE-918`, `OWASP LLM01`, `OWASP LLM09`, and `NIST SP 800-53 SC-24`.

## 5. Configuration & Defaults

- `FLM05_MIN_FREE_OS_RAM_BYTES`: `1073741824` (`1 GiB`).
- `MAX_WAIT_TIMER_SECS`: `900` (`15 min`).
- `MAX_PARALLEL_TIMERS_PER_SESSION`: `32`.
- `WAIT_STATE_SCHEMA_V1`: `nexus.wait_state.v1`.
- `MAX_BATCH637_BODY_BYTES`: `16384` (`16 KiB`).

## 6. Verification

- Unit tests across `square_gate`, `engine_conformance`, `approval_surface_audit`, `diff_explain_outline`, `wait_dag_scheduler`, `batch637_routes`, `external_model_audit`, `engine_info_and_catalog`, and `frontmatter_and_screen_helpers`.
- `cargo clippy -p nexus-runtime -- -D warnings`
- `cargo test -p nexus-runtime --lib <module>`
- `python -I scripts/coverage-audit.py --check`
- `python -I scripts/master-roadmap-inventory.py` and `--check`

## 7. References & Citations (`T1-F20-02`)

- `NBS-12`, `Black-Hole v7.1`, `FLM-05`, `ACC` paired-CI switchable rule: internal Nexus-Mono-Repo architecture & cross-cutting requirements (`CCR-1`, `CCR-5`, `CCR-6`).
- `ALR-1`, `ALR-4`, `ALR-8`: Engine Protocol v1 schema, conformance, and `"native"` vs `"alternative"` benchmark labeling.
- `NFL-3`, `NFL-7`, `UNX-QA-12`: Direct external model layout discovery, non-LLM folder exclusion, and task-level conversion fidelity gating.
- `NTI-53`, `NTI-69`, `NTI-99`, `NTI-108`, `NTI-125`, `NTI-150`, `NTI-151`, `NTI-154`: Native tool integration contracts, `OWASP LLM01` / `LLM09`.
- `WAIT-03..06`, `RTM-15`, `SWP-17`: Non-interrupting WaitBoard scheduling, Little's Law WIP sizing, and P2P map-merge interop.
