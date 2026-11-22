# NEXUS Engine roadmap status

This page is the concise project-status landing page. The feature-by-feature ledger is [`../PROJECT.md`](../PROJECT.md), release gates are [`RELEASE-VALIDATION.md`](RELEASE-VALIDATION.md), and the research architecture plus long-horizon goals live in [`roadmap/NXLLM-ROADMAP.md`](roadmap/NXLLM-ROADMAP.md).

## State of the integrated tree

| Area | Repository state | What is not yet established |
|---|---|---|
| Track 1 middleware | `cargo test --workspace` (`212` passed, `0` failed, `4` WGPU ignored), `cargo build --release --workspace`, root `npm test` (`93/93` `mcp-gateway`, `7/7` `nexus-cli`, `29/29` `nexus-desktop`, `5/5` `baseline-runner`), `234/234` Tier 1–4 E2E tests, Tier 5 adversarial tests (`mcp_gateway_http` `93/93` + `rust_proxy_policy` `1/1`), `31/31` `nexus-proxy` (`21` routes), `16/16` `nexus-store`, `13/13` `nexus-airlock`, and live `11/11` `run_gateway_proxy_integration.mjs` bridge checks ALL pass on Linux | Docker container smoke run and live external Ollama/third-party MCP server trials on dedicated target hardware remain environment-dependent |
| Native model path | `nexus-ollama`, `SafeTensors-NX` / `.nexus` v1 & `.nxm` v2 (`M x #B` Elastic Slicer, Scale-Agnostic Cycler `3B`–`5.00T+`, Live Growth `>600B`, Distributed `5.00T` Swarm), kernels, and `nexus-runtime` (`68` lib + `1` bin + `13` integration [`3` WGPU ignored]) build and pass `cargo test --workspace` + `16860/16860` capability checklist; Python `114` unit tests (`111` passed, `3` skipped: Windows batch/opt-in WGPU) pass | Measured tok/s throughput, real-checkpoint long-context quality, and constrained-device benchmarks on live HuggingFace/Ollama checkpoints remain outstanding |
| Studio desktop | `packages/nexus-desktop` Studio (`127.0.0.1:11438`) passes `29/29` tests with 8 views including `Fourth Mode & 5T Swarm`, `Dual-Mode Wiki & Tutorials`, `Developer API Docs`, and `Settings & Control` (`+ 1/1` `src-tauri` headless test); `desktop/electron` Command Center passes `76/76` headless tests including Fit Calculator (`coreB` math fix), Safe Diagnostics Copy, Overview inspect/prune, & `Ctrl+K` tab cycler (`desktop/rust` model registry passes `4/4` via `rustc --test`, while full `desktop/rust` Tauri binary linking requires `javascriptcoregtk-4.1`) | Real-window Electron GTK/macOS/Windows launch, `--features native-webview` Tauri build (requires `javascriptcoregtk-4.1`/`libsoup-3.0`/WebKitGTK), packaged installers, and multi-host LAN cluster trials |
| Conversion | Native Rust `.nexus` / `SafeTensors-NX` compiler + Python GGUF prototype both build and pass fixture suites | General dense→MoE/SSM transformations still require training/distillation; synthetic fixtures alone cannot guarantee broad checkpoint quality |
| Performance tuning | Runtime benchmark CLI, `baseline-runner` (`5/5`), `scripts/benchmark-http.py`, and Studio benchmark controls pass fixture checks | User-targeted adaptive multi-run tuner (N9/M9) and published real-hardware tok/s tables remain planned |
| Long-horizon research | Fourth Mode 16,860-capability spec + distributed 5.00T swarm architecture and N10 north-star goals are implemented in Rust/docs | Recurring dated feasibility notebook/experiment cadence (N10/M10) remains ongoing |

## Verification honesty

Code in the repository, a passing synthetic fixture, and a measured real-model result are three different levels of evidence. Release notes should state exactly which tests and hardware runs were performed. In particular, do not claim that a 600B–5.00T model can reach 100 tokens/second on ordinary hardware without committed per-device hardware measurements: record the model, device, workload, quality budget and actual repeated measurements. “Not feasible on this profile today” is a current result, not a permanent conclusion about future algorithms or hardware.

## Next priorities

1. Run CI container smoke (`docker build` + mock `/health`) and target-hardware real-checkpoint validation (`llama3.2:1b` / Qwen / DeepSeek) via `scripts/validate-all.py` on Windows 11 and Linux GPU hosts.
2. Package signed desktop installers for `desktop/electron` and compile `desktop/rust` Tauri v2 binaries on target GUI hosts.
3. Implement N9/M9 on top of a verified inference path: opt-in hardware/model profile, feasibility preflight, bounded adaptive benchmark rounds, measured candidate comparison, quality/resource limits, and honest infeasibility reports.
4. Operationalize N10/M10's dated feasibility notebook and revisit it each major milestone/release-planning cycle as model methods and hardware change.

