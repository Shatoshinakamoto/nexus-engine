# Async Wait Timers, Rubric Meta-Metrics, External Model Alias Fix & Starter Packs (`U40` / `U41` / `U42`)

## Overview

This batch lands four foundational building blocks across `nexus-runtime` and `nexus-bench`:

1. **Non-interrupting parallel `WaitBoard` (`WAIT-01..03`)** — `crates/nexus-runtime/src/wait_board.rs`
2. **Calibrated rubric meta-metrics, v2 rubrics, axis weighting & distil gate (`RUBRIC-01..04`)** — `crates/nexus-bench/src/meta_metrics.rs` & `crates/nexus-bench/data/rubrics-v2.json`
3. **External model prefix alias lookup (`PACK-01`)** — `crates/nexus-runtime/src/direct_load.rs::find_listed`
4. **Declarative starter packs & `SPEC2PROJ` DAG validator (`PACK-02`, `PACK-04`)** — `crates/nexus-runtime/src/domain_packs.rs` & `crates/nexus-runtime/src/spec_to_project.rs`

## How it works

- `WaitBoard` parks up to `16` bounded timers (`1..=900 s`, `7,200 s` default session budget) backed by `tokio::sync::Notify` wakeups so independent `ready_tasks` keep running while timers wait reactively on deadlines or `wake_on` events.
- `meta_metrics` uses exact integer micro-units (`MICRO_SCALE = 1_000_000`) for raw/normalized `MAE`, `MRR@k`, exact/within-1 agreement, Cohen's `κ`, Spearman's `ρ` (average ties + `isqrt_u128`), `MEA`/`MRA` alias warnings, and `judge_weight_micro` calibration decay (`0` when items `< 10`, `MAE > 0.15`, or agreement `< 0.60`).
- `find_listed` matches exact `lmstudio:<id>` (when `DirectSource::Lmstudio`) and `ollama:<ref>` (when `DirectSource::Ollama`) strings strictly against the runtime's own scanned listing—never touching disk with caller text.
- `domain_packs` registers 8 starter packs across 5 hardware profiles whose `opt_in_mcp_ids` are verified by unit test against `default_native_mcp_catalog()`. `spec_to_project` extracts `- [ ] task | deps: ... | files: ...` lines from Markdown-only specs and enforces acyclic DAG order with zero concurrent file-ownership overlap.

## How it is secure

- **Path traversal & symlink containment (`CWE-22`, `CWE-59`, `OWASP ASVS L2 V12.3`)**: `find_listed` compares caller text only against listed entries; `spec_to_project` rejects NUL bytes, absolute paths, drive prefixes, backslash escapes, and `..` segments.
- **Session isolation & resource bounds (`CWE-639`, `CWE-203`, `CWE-400`, `NIST SP 800-53 SC-5 / SI-10`)**: `WaitBoard` rejects cross-session reads/cancels uniformly with `NotFound`, enforces `1..=900 s` timers, `16` active timers, and `8` events per timer.
- **Deterministic scoring & non-repudiation (`NIST SP 800-53 AU-10`, `CWE-190`)**: `meta_metrics` uses `i128` checked integer arithmetic with zero floating-point drift; uncalibrated judges strictly receive `w_judge = 0`.
- **Deny-by-default (`CCR-2`, `CCR-6`)**: All starter packs default to `default_enabled = false` and `silent_download_allowed = false`, with PE draft-only flags on CAD and UE5 blueprint packs.

## How to use it

- Call `WaitBoard::register`, `resolve_event`, and `ready_tasks` from orchestrators instead of sleeping synchronously or busy-polling.
- Call `meta_metrics::judge_weight_micro` when weighting LLM-as-a-Judge observations; keep `MAE` and Multi-Rater Agreement separate from candidate task accuracy.
- Use `direct_load::resolve_model_request` for listed `lmstudio:<id>` and `ollama:<ref>` strings while leaving `validate_model_name` strict for filesystem stems.
- Validate Markdown-only specs via `extract_markdown_spec_tasks` + `validate_spec_dag` before dispatching parallel worktrees.

## Dependencies

Existing workspace crates only (`std`, `serde`, `thiserror`, `tokio`, and internal `nexus_bench::judge` constants). Zero new third-party dependencies.

## Limitations

These modules are tested library surfaces; desktop UI Starter Packs pickers (`PACK-05`), live `nexus-bench` + HF commit SHA pinning (`PACK-03`), HTTP wait-timer tool wiring (`WAIT-02/03`), and live `score.rs`/`distil_job.rs` call-site wiring for `RUBRIC-03/04` remain scheduled follow-ups.

## Troubleshooting

- **`WaitError::NotFound`**: Ensure the session ID matches the timer owner.
- **`SpecDagError::OverlappingOwnership`**: Add a `deps:` edge serializing tasks that edit the same file.
- **`SpecDagError::UnsafePath`**: Use normalized relative paths without `..`, drive letters, or leading slashes.
- **Refused `lmstudio:` / `ollama:` name**: Verify the exact model ID appears in `list_direct_models`.
