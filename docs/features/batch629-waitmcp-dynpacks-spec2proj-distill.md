# Dynamic Starter Packs, WaitBoard MCP Tools, SPEC2PROJ Waves & Rubric Distillation Gate

## Overview

This batch connects `U40`, `U41`, and `U42` across runtime routes, CLI tooling, and Desktop UI (`CCR-2`, `CCR-3`):

- **Dynamic custom domain pack loader (`dynamic_pack_loader.rs`)** — validates and loads user-supplied JSON pack manifests (`nexus.custom-domain-packs.v1`) alongside the 10 compiled-in packs without recompiling.
- **Native `WaitBoard` + `WaitDAG` MCP tool layer (`wait_board_mcp.rs`, `wait_dag_mcp.rs`)** — exposes 8 session-isolated MCP tools (5 `WaitBoard`: `nexus_wait_register`, `nexus_wait_list`, `nexus_wait_cancel`, `nexus_wait_event`, `nexus_wait_ready`; plus 3 `WaitDAG` v2: `nexus_wait_dag_plan`, `nexus_wait_dag_step`, `nexus_wait_dag_wake`) enforcing `1..=900 s` bounds, `<= 32` parallel `WaitDAG` timers, and non-interrupting execution.
- **`SPEC2PROJ` parallel wave planner & dry-run scaffold manifest (`spec_to_project.rs`)** — extends Markdown-only DAG validation with `plan_spec_waves` and `build_scaffold_manifest` (`dry_run: true`).
- **Calibrated rubric distillation & training gate (`rubric_distill_gate.rs`, `nexus-bench distill-gate`)** — filters candidate teacher/SFT samples using `w_judge` from `MAE` + Multi-Rater Agreement, separates `U = floor(1000 * Q^0.75 * B^0.25)` from `mae_regression`/`mrr_at_k`/`judge_calibration_mae`, and caps `spatial-cad-blueprint-v2` at `3` without a draft-only banner.
- **Desktop UI picker panel (`WaitPackSpecCard.tsx` in `Research.tsx`)** — picker-first selectors for 10 domain packs, 5 hardware targets (`NVIDIA`, `AMD`, `Apple`, `Intel`, `CPU`), VRAM headroom, parallel wait timers, and `SPEC2PROJ` wave previews.
- **Ollama `manifests-v2` fallback (`crates/nexus-ollama/src/ollama.rs`)** — rescues models whose legacy `manifests/` entry is missing or zero-filled/corrupted (observed live on `A:\OllamaModels`, where `28/62` `manifests/` entries were NUL-byte zeroed while `manifests-v2/ollama.com/...` held valid JSON).

## How it works

Four management-token-gated routes are mounted in `crates/nexus-runtime/src/server.rs` (`wait_pack_routes.rs`):

- `GET /v1/nexus/waits/mcp-tools` (lists all 8 tools: 5 `nexus_wait_*` + 3 `nexus_wait_dag_*`)
- `POST /v1/nexus/waits/mcp-call` (dispatches all 8 tools with session isolation)
- `POST /v1/nexus/packs/validate-custom`
- `POST /v1/nexus/spec2proj/scaffold`

`nexus-bench distill-gate` invokes `nexus_bench::rubric_distill_gate::evaluate_distill_sample` directly using deterministic integer micro-units.

## How it is secure

- **Deny-by-default & zero silent downloads (`CCR-2`):** Custom packs must declare `default_enabled: false` and `silent_download_allowed: false`, and reference only real `default_native_mcp_catalog()` IDs.
- **Session isolation (`CWE-639`):** `POST /v1/nexus/waits/mcp-call` binds `session_id` strictly from the top-level request field; injecting `session_id` inside `arguments` fails `deny_unknown_fields`, and cross-session cancels return uniform `404`.
- **Path traversal & symlink refusal (`CWE-22`, `CWE-59`):** `build_scaffold_manifest` normalizes relative paths rejecting `..`, drive prefixes, absolute roots, and NUL bytes; `load_custom_packs_from_file` refuses symlinks and oversize files.
- **Resource bounds (`CWE-400`):** Caps custom pack manifests (`256 KiB`, `64` packs), spec Markdown (`256 KiB`, `256` tasks), and wait timers (`1..=900 s`, `16` active per session).
- **Safety banner cap (`CCR-6`):** `spatial-cad-blueprint-v2` samples missing a draft-only PE disclaimer are capped at score `3` and rejected from distillation corpora.
- **Compliance references:** NIST SP 800-53 (AC-3, CM-7, SI-10, SC-5), OWASP ASVS L2 (V4.1, V5.1, V12.3).

## How to use it

```bash
nexus-bench distill-gate --rubric spatial-cad-blueprint-v2 --score 9 --draft-banner \
  --cal-items 50 --mae-micro 100000 --agreement-micro 850000
```

Call `GET /v1/nexus/waits/mcp-tools`, `POST /v1/nexus/waits/mcp-call`, `POST /v1/nexus/packs/validate-custom`, and `POST /v1/nexus/spec2proj/scaffold` with the management token, or open the **Research** view in NEXUS Desktop (`WaitPackSpecCard`).

## Dependencies

Existing workspace crates only: `std`, `serde`, `serde_json`, `thiserror`, `axum`, `tokio`, `nexus-bench`. Zero new crates.

## Limitations

- `SPEC2PROJ` scaffold endpoint returns a `dry_run: true` manifest only; callers perform approved workspace writes inside their own sandboxed filesystem tool.
- `WaitPackSpecCard` stages preview timers and DAG parses locally in the UI without polling the server when idle (`CCR-5`).
- Custom pack validation checks manifest policy without mutating global runtime pack state.

## Troubleshooting

- **`PolicyViolation` (`packs/validate-custom`):** Set both `default_enabled` and `silent_download_allowed` to `false`.
- **`UnknownMcpId`:** Use only pack IDs listed by `default_native_mcp_catalog()`.
- **`accepted: false` (`distill-gate`):** Ensure `w_judge_micro > 0` (`cal_items`, low `mae_micro`, `agreement_micro >= 600000`) and pass `--draft-banner` for `spatial-cad-blueprint-v2`.
