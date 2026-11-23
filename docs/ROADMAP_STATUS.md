# NEXUS Engine roadmap status

This page is the concise project-status landing page. The feature-by-feature ledger is [`../PROJECT.md`](../PROJECT.md), release gates are [`RELEASE-VALIDATION.md`](RELEASE-VALIDATION.md), and the research architecture plus long-horizon goals live in [`roadmap/NXLLM-ROADMAP.md`](roadmap/NXLLM-ROADMAP.md).

## State of the integrated tree

| Area | Repository state | What is not yet established |
|---|---|---|
| Track 1 middleware | `cargo test --workspace`, `cargo build --release --workspace`, root `npm test`, `234/234` Tier 1–4 E2E tests, Tier 5 adversarial tests, `nexus-proxy` (`33/33` tests; `26` routes incl. `/nexus/config`, `/nexus/config/reset`), `nexus-store` (`17/17`), `nexus-airlock` (`14/14`), and live `run_gateway_proxy_integration.mjs` (`11/11`) pass on Linux | Docker container smoke run and live external Ollama/third-party MCP server trials on dedicated target hardware remain environment-dependent |
| Native model path | `nexus-ollama` (`30/30`), `SafeTensors-NX` / `.nexus` v1 & `.nxm` v2, kernels (`25/25`, `1` ignored), and `nexus-runtime` (`77` lib + `1` bin + `13` integration [`3` WGPU ignored]; incl. `/v1/nexus/auto-configure`, `/v1/nexus/tune-for-device`, `/v1/nexus/runtime/config/reset`, `16860/16860` capability checklist) pass; Python unit tests pass with declared skips (`3` Windows/opt-in WGPU) | Measured tok/s throughput, real-checkpoint long-context quality, and constrained-device benchmarks on live HuggingFace/Ollama checkpoints remain outstanding |
| Studio desktop | `packages/nexus-desktop` Studio (`127.0.0.1:11438`) passes `32/32` tests (`src-tauri` headless `2/2`) with 8 views incl. Sidebar Active Mode Ribbon, Pipeline Flow SVG, `4-Mode × Low–Ultra` Auto-Run Bars, `4×4` Hardware Fit Matrix, **N9/M9 Analytic Device Tuner** + **Context Scaling SVG**, **Fourth Mode & 5T Swarm** + **Safeguards**, **Dual-Mode Wiki & Tutorials** (`12` topics, `8` tutorials), **Developer API Docs** (`v2.5.0`, `11` families), and **Dev Control Plane + Config Diff**; `desktop/electron` Command Center passes `81/81` headless tests; `desktop/rust` headless modules pass `12/12` `cargo test` (`App.tsx` esbuild verified) | Real-window Electron GTK/macOS/Windows launch, `desktop/rust/frontend` `npm install` + Vite build, `--features native-webview` Tauri build (`webkit2gtk-4.1`), packaged installers, and multi-host LAN cluster trials |
| Conversion | Native Rust `.nexus` / `SafeTensors-NX` compiler + Python GGUF prototype both build and pass fixture suites | General dense→MoE/SSM transformations still require training/distillation; synthetic fixtures alone cannot guarantee broad checkpoint quality |
| Performance tuning | **N9 / M9 analytic roofline estimator** (`POST /v1/nexus/tune-for-device`, `POST /api/desktop/tune-for-device`) evaluates all 16 `(mode, tier)` candidates, separates theoretical bounds from measured runs, and rejects oversized targets (`600B @ 100 tok/s`) with `NOT_FEASIBLE_ON_THIS_PROFILE`; `baseline-runner` (`6/6`) + `scripts/benchmark-http.py` + `scripts/benchmark-native.py` pass fixtures | Measured repeated multi-round live-checkpoint tok/s calibration across real GPU/edge devices (N9/M9 hardware exit gate) remains open |
| Long-horizon research | Fourth Mode 16,860-capability spec + distributed 5.00T swarm architecture and N10 north-star goals are implemented in Rust/docs | Recurring dated feasibility notebook/experiment cadence (N10/M10) remains ongoing |

## Verification honesty

Code in the repository, a passing synthetic fixture, an analytic hardware roofline bound, and a measured real-model result are distinct levels of evidence. Release notes must state exact test counts, hardware used, and separate theoretical roofline bounds (`analytic_optimistic_tps_bound`) from measured benchmarks. In particular, do not claim that a 600B–5.00T model can reach 100 tokens/second on ordinary hardware without committed per-device hardware measurements: record the model, device, workload, quality budget and actual repeated measurements. “Not feasible on this profile today” (`NOT_FEASIBLE_ON_THIS_PROFILE`) is a current result, not a permanent conclusion about future algorithms or hardware.

## Next priorities

1. Run CI container smoke (`docker build` + mock `/health`) and target-hardware real-checkpoint validation (`llama3.2:1b` / Qwen / DeepSeek) via `scripts/validate-all.py` on Windows 11 and Linux GPU hosts.
2. Package signed desktop installers for `desktop/electron` and compile `desktop/rust` Tauri v2 binaries on target GUI hosts.
3. Connect N9/M9's analytic preflight + Studio UI to repeated live real-checkpoint benchmark rounds across target hardware profiles and record committed tok/s evidence.
4. Operationalize N10/M10's dated feasibility notebook and revisit it each major milestone/release-planning cycle as model methods and hardware change.

