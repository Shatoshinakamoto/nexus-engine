# MCP Benchmark Contract, Game Engine Bridges & License-Gated Spatial Datasets (`NMCP-03`, `SPATIAL-05/06`)

## 1. Overview

This companion batch extends `NMCP-02` (`U37`) and `SPATIAL-01..03` (`U39`) with three deterministic, zero-new-dependency runtime modules:

- **`crates/nexus-runtime/src/mcp_benchmark.rs` (`NMCP-03`):** Evaluates cold spawn, first-call latency, warm nearest-rank `p50`/`p95`/`p99`, idle RSS, idle CPU, crash recovery, and turn-0 token savings across `RustNative`, `GoStdio`, `TypeScriptStdio`, `PythonStdio`, and `ArmsLengthCli` runtimes.
- **`crates/nexus-runtime/src/spatial_engine_bridges.rs` (`SPATIAL-05`):** Preflight validator and argv-only command planner for Unreal Engine 5 Blueprints (allow-listed node classes, cycle check, Nanite/LOD/triangle budgets), Unity 6 batch mode, Godot 4 headless CLI, and Blender GPLv3 arm's-length CLI (`--background --factory-startup --disable-autoexec`).
- **`crates/nexus-runtime/src/spatial_datasets.rs` (`SPATIAL-06`):** Per-item license-gated manifest filter for `ABC`, `DeepCAD`, `Fusion 360 Gallery`, `Objaverse-XL`, and `Open BIM/IFC` corpora.

## 2. How it works

1. `evaluate_mcp_benchmark()` validates imported samples, computes nearest-rank percentiles and token-savings percentage, flags `CCR-1`/`CCR-5` budget violations, and `rank_runtime_candidates()` orders passing candidates deterministically.
2. `validate_ue5_blueprint()` runs 3-color cycle detection and allow-list checks before `plan_engine_bridge()` emits shell-free argv arrays.
3. `filter_spatial_training_pack()` checks content SHA-256 digests, duplicate IDs, per-item licenses, PII flags, and item/byte caps before accepting artifacts into a training pack.

## 3. How it is secure

- **Input validation (`NIST SP 800-53 SI-10`, `OWASP ASVS V5.1`, `CWE-20`):** Rejects `NaN`/`Inf`/negative metrics, invalid SHA-256 strings, control characters, and unknown JSON fields (`deny_unknown_fields`).
- **Execution isolation (`CCR-6`, `CWE-78`, `CWE-94`):** Blocks `SandboxBoundary::HostUnisolated`, inline `--python-expr`, unsafe Blueprint node classes, and `..`/absolute/metacharacter paths (`CWE-22`).
- **License isolation & supply chain (`OWASP LLM03`, `NIST SP 800-53 AC-3`):** Denies in-process linking of GPLv3 Blender and ensures a permissive macro license (such as `ODC-By`) never overrides `CC-BY-NC`, `Proprietary`, or `Unknown` per-item licenses.
- **Resource bounds (`CWE-400`):** Caps warm sample arrays (10,000), Blueprint graphs (512 nodes / 1,024 edges), paths (256 chars), and training-pack item/byte totals.

## 4. How to use it

```bash
cargo test --locked -p nexus-runtime --lib mcp_benchmark
cargo test --locked -p nexus-runtime --lib spatial_engine_bridges
cargo test --locked -p nexus-runtime --lib spatial_datasets
```

## 5. Dependencies

Zero new crates or npm packages added. Reuses `crate::cad_3d_interchange::SandboxBoundary` and `crate::native_mcp_registry::McpRuntimeKind`.

## 6. Limitations & known risks

- These modules enforce contracts and produce validated plans/reports without executing live external editor binaries or downloading third-party datasets.
- Live cold/warm timing runs on Windows/Linux (`NMCP-03` measurements) and real UE5/Blender smoke tests (`SPATIAL-05`) require the owner's workstation with those tools installed.

## 7. Troubleshooting

- `InvalidMetric` / `InvalidCpuPercent`: ensure imported timings are finite non-negative numbers and CPU is in `0..=100`.
- `DisallowedNodeClass` / `InlineScriptDenied`: remove OS/exec nodes and inline Python flags; stage reviewed scripts inside the sandbox.
- `NON_COMMERCIAL_ITEM` / `UNKNOWN_ITEM_LICENSE` / `PII_NOT_STRIPPED`: exclude restricted or unstripped items before building a commercial `Spatial-LoRA` pack.
