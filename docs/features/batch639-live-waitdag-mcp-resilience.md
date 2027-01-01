# Batch 639: Live `WaitDAG` v2 MCP Tools, Resilience Routes & All-Format External Model Audit

## 1. Overview

Batch 639 exposes the Wave N2/N3 `WaitDAG` v2 live coordinator (`wait_dag_live_executor.rs`) and resilience/OpenLife controllers (`wave_n3_resilience_openlife.rs`) over management-token-gated Axum HTTP routes (`batch639_routes.rs`) and native MCP tool schemas (`wait_dag_mcp.rs`), backed by end-to-end all-format external model loading and path-traversal integration tests (`tests/all_model_formats_and_external_roots.rs`).

## 2. Architecture & Design

- **`crates/nexus-runtime/src/wait_dag_mcp.rs`**: exposes `nexus_wait_dag_plan`, `nexus_wait_dag_step`, and `nexus_wait_dag_wake` enforcing `1..=900 s` timer bounds, `<= 32` active parallel timers, `<= 128` subtasks, early `wake_on` event wakeup, and non-interrupting `interrupts_foreground: false` route dispatch (`CCR-1`, `CCR-5`).
- **`crates/nexus-runtime/src/batch639_routes.rs`**: exposes 6 bounded (`<= 16 KiB`, `deny_unknown_fields`) handlers mounted in `crates/nexus-runtime/src/server.rs`.
- **`crates/nexus-runtime/tests/all_model_formats_and_external_roots.rs`**: verifies container recognition across `.gguf`, `.safetensors`, `.nexus` v1, `.nxm`, `.nxdb`, `NEXUS-UMFS-v1` (pickle refusal), `.onnx`, and `.dbrt`, verifies cross-drive external roots (`A:\OllamaModels`, `C:\Users\john1\.lmstudio\models`, spaces in `NEXUS Desktop`) pass with zero false-positive traversal conflicts, rejects 12+ hostile `CWE-22`/`CWE-59`/`CWE-918`/UNC/ADS/NUL vectors, and runs a 3-timer parallel `WaitDagLiveExecutor` + MCP flow.

## 3. Security & Trust Boundaries

- **CWE-306 (Management Gate)**: `/v1/nexus/wait-dag/`, `/v1/nexus/resilience/`, and `/v1/nexus/openlife/` are listed in `MANAGEMENT_PREFIXES` in `crates/nexus-runtime/src/server.rs`.
- **CWE-20 / CWE-400**: strict `deny_unknown_fields`, `16 KiB` body cap (`MAX_BATCH639_BODY_BYTES`), `<= 32` parallel timers, `<= 32` canary probe samples per request, `<= 16` wake events per step.
- **CWE-22 / CWE-59 / CWE-918**: `external_model_audit` rejects traversal, percent-encoded escapes, NTFS ADS colons, drive/root-relative paths, UNC/device paths, and symlink escapes before touching disk.
- **CWE-532**: `repro-capsule` scrubs tokens (`sk-`, `ghp_`, `github_pat_`, `Bearer `) dynamically before computing the SHA-256 digest.
- **CWE-639**: `session_id` is passed outside untrusted MCP tool arguments.

## 4. API / HTTP Routes

All routes sit behind `NEXUS_MANAGEMENT_TOKEN` in `crates/nexus-runtime/src/server.rs` (`<= 16 KiB` body cap):

- `POST /v1/nexus/wait-dag/live-step` -> `handle_wait_dag_live_step`
- `POST /v1/nexus/wait-dag/live-wake` -> `handle_wait_dag_live_wake`
- `POST /v1/nexus/wait-dag/mcp-call` -> `handle_wait_dag_mcp_call`
- `POST /v1/nexus/resilience/repro-capsule` -> `handle_resilience_repro_capsule`
- `POST /v1/nexus/resilience/canary-probe` -> `handle_resilience_canary_probe`
- `POST /v1/nexus/openlife/evaluate` -> `handle_openlife_evaluate`

## 5. Configuration & Defaults

- `MAX_BATCH639_BODY_BYTES`: `16384` (`16 KiB`).
- `MAX_WAIT_TIMER_SECS`: `900` (`15 min`).
- `MAX_PARALLEL_TIMERS_PER_SESSION`: `32`.
- OpenLife defaults strictly off (`default_enabled: false`, `wake_interval_secs >= 60`).
