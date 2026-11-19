# NEXUS Engine roadmap status

This page is the concise project-status landing page. The feature-by-feature ledger is [`../PROJECT.md`](../PROJECT.md), release gates are [`RELEASE-VALIDATION.md`](RELEASE-VALIDATION.md), and the research architecture plus long-horizon goals live in [`roadmap/NXLLM-ROADMAP.md`](roadmap/NXLLM-ROADMAP.md).

## State of the integrated tree

| Area | Repository state | What is not yet established |
|---|---|---|
| Track 1 middleware | Proxy/Gateway bridge, trusted ToolCard policy sync, a real stdio fixture, live integration smoke-test harness, and CI/Windows runner wiring are constructed; local Gateway tests pass | Rust build/runtime and the new proxy↔Gateway harness are not yet executed; full Tier 1–5/release verification and live external MCP/Ollama behavior remain outstanding |
| Native model path | `nexus-ollama`, `.nexus` v1 format, kernels and `nexus-runtime` are in source; synthetic GGUF-reader and weight-compiler JSON/SafeTensors CLI tests pass; a live cached-Ollama inspect→Q8_0 compile→native prompt validation lane is constructed | Cargo build/test results and actual `llama3.2:1b` Ollama/proxy/converted-runtime execution remain outstanding; broad checkpoint compatibility, quality, speed and constrained-device behavior are not yet established |
| Studio desktop | `packages/nexus-desktop` provides a loopback Studio implementation and Tauri scaffold; `desktop/electron` provides the separately tested Electron shell/catalog/graph | Desktop packaging, real model workflows, shared-shell feature parity and live API checks |
| Conversion | Compiler code and a limited Python GGUF reference prototype exist | General dense→MoE/SSM transformations still require training/distillation; source parsing alone cannot guarantee quality |
| Performance tuning | Runtime benchmark command exists; comparative benchmark infrastructure is in progress | The user-targeted adaptive multi-run tuner (N9/M9) is planned, not implemented; no target tok/s is guaranteed |
| Long-horizon research | North-star goal and candidate research directions are documented | The recurring feasibility notebook/review loop (N10/M10) is a planned process goal, not yet operationalized |

## Verification honesty

Code in the repository, a passing synthetic fixture, and a measured real-model result are three different levels of evidence. Release notes should state exactly which tests and hardware runs were performed. In particular, do not claim that a 600B model can reach 100 tokens/second on ordinary hardware: record the model, device, workload, quality budget and actual repeated measurements. “Not feasible on this profile today” is a current result, not a permanent conclusion about future algorithms or hardware.

## Next priorities

1. Run Rust workspace validation and execute the new live proxy↔Gateway smoke test on Windows 11; the Windows bundle now collects shareable command logs and the CI release gate requires the same bridge test. Then run the remaining E2E and container gates. Synthetic Python converter/compiler smoke tests pass, but real-checkpoint validation remains required before marking M5/M6 complete.
2. Validate compiler/runtime behavior on representative real Ollama GGUF and SafeTensors checkpoints; publish quality and resource reports.
3. Integrate the two desktop surfaces with a shared capability contract, explicit conversion status and actual runtime operations (the swarm editor alone is not an executor).
4. Implement N9/M9 only on top of a verified inference path: opt-in hardware/model profile, feasibility preflight, bounded adaptive benchmark rounds, measured candidate comparison, quality/resource limits, and honest infeasibility reports.
5. Start N10/M10's dated feasibility notebook and revisit it each major milestone/release-planning cycle as model methods and hardware change.
