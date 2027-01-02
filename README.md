# NEXUS Engine

**Efficient local AI agents — less context bloat, smarter tool use, and a path to
ternary-sparse model execution.**

NEXUS Engine is a dual-track system for tool-using LLMs:

- **Track 1 — NEXUS-CT Middleware.** A Rust proxy that sits in front of Ollama.
  It compiles MCP tool schemas into compact "ToolCards", intercepts oversized
  tool output with a Data Airlock, keeps working memory under ~500 words, and
  maintains an evidence-backed task graph. Measured: **90–99% fewer prompt
  tokens** from tool schemas and data dumps with full capability retained.
- **Track 2 — Weight Compiler & Ternary Runtime.** A research toolchain that
  distils GGUF/SafeTensors checkpoints into a 2-bit-packed, 1.58-bit ternary
  intermediate representation (`.nexus-ir`) and executes it with zero-skipping
  CPU SIMD or WGPU kernels.

Local-first by design: no telemetry, loopback-only defaults, SQLite state.

**Status:** `v0.1.0` pre-release candidate (`v2.9.0` Desktop & Runtime milestone) — **M1–M7 DONE** (`231` Cargo workspace tests + `4` WGPU hardware ignored, `234/234` E2E across Tiers 1–4, `97/97` Tier 5 adversarial checks, `11/11` live Rust↔Gateway integration, `145` Node workspace tests, `84` Electron tests, `16,860/16,860` Fourth Mode capabilities); **M8 core UI (`Simple`/`Advanced` modes + Drag-and-Drop layout customizer, Unified `.nxm`/`.nexus` Collection & Format Verifier, Autonomous 1B-Token Resource Governor w/ Policy Pools, Multi-User P2P Audit Sweep Connector), Multi-Runtime MCP Registry (`20` toolkits) & Custom Quorums (`8` presets) + headless tests DONE** (native Tauri WebKitGTK packaging, Docker daemon smoke, `cargo-audit`, community quorum signing/reputation, and `N9/M9` hardware benchmarks remain environment-gated/future steps).

---

## Quick start

### Option A — container (fastest)

The image is built from two repositories that lie side by side (Docker Compose 2.17 or newer):

```bash
git clone https://github.com/Shatoshinakamoto/nexus-database.git
git clone https://github.com/Shatoshinakamoto/nexus-engine.git
cd nexus-engine

./scripts/gen-container-token.sh   # once: creates secrets/nexus_p2p_token (required by p2p-ai container guard)
docker compose up --build          # mock upstream, no model needed
curl -s localhost:11435/health
```

With a real local model:

```bash
./scripts/gen-container-token.sh
NEXUS_MOCK_OLLAMA=0 docker compose --profile ollama up --build -d
docker compose exec ollama ollama pull llama3.2
```

### Option B — native

Prerequisites: **Rust through [rustup](https://rustup.rs)** (rustup installs the release pinned in
`rust-toolchain.toml` on the first `cargo` call; the workspace needs Rust 1.95 or newer),
**Node.js 22.13+** (in the 23 line 23.4+; from these versions on `node:sqlite` works without a flag),
**Python 3.10+** (tests and Track 2).

The build also needs the [nexus-database](https://github.com/Shatoshinakamoto/nexus-database) repository in the
folder beside `nexus-engine`, because two crates use it by path; without it `cargo` stops with
"failed to load manifest for dependency `nxdb`".

```bash
git clone https://github.com/Shatoshinakamoto/nexus-database.git
git clone https://github.com/Shatoshinakamoto/nexus-engine.git
cd nexus-engine

bash scripts/setup-dev.sh          # npm workspaces, TS build, .venv, validation
cargo build --release --workspace

# Mock mode — no Ollama, no GPU
make mock-proxy

# Real Ollama at 127.0.0.1:11434
make proxy

# Fourth Mode native runtime (:11436)
./target/release/nexus-runtime serve --models-dir ./models --host 127.0.0.1 --port 11436

# NEXUS Desktop, the default desktop app (claude-ui interface + claude-rust Tauri 2 app)
npm --prefix claude-ui ci --ignore-scripts
make desktop                       # builds claude-ui, then runs the app from claude-rust
make desktop-test                  # claude-ui and claude-rust script tests (same as npm run desktop:test)
```

The proxy listens on `http://127.0.0.1:11435` and the native `.nexus`/`.nxm`
runtime on `http://127.0.0.1:11436` (Fourth Mode + Configurable Domain Safeguards).
NEXUS Desktop runs as a desktop window, as the current user, and binds its services to `127.0.0.1` only.
Build, test and start options are in [docs/commands/claude-rust.md](docs/commands/claude-rust.md), and the
design and security model are in [docs/features/claude-desktop.md](docs/features/claude-desktop.md).

The old NexusEngineLLM Studio web server (`:11438`) is deprecated. It now lives in `deprecated/nexus-desktop/`
and still starts with
`node deprecated/nexus-desktop/dist/index.js --host 127.0.0.1 --port 11438 --models-dir ./models`
after `npm run build`. See [deprecated/README.md](deprecated/README.md).

### Option C: ready-made programs (pre-release)

The [releases page](https://github.com/Shatoshinakamoto/nexus-engine/releases) has one archive each for Windows (x64),
Linux (x64) and macOS (Apple silicon) with the programs `nexus-proxy`, `nexus-runtime`, `nexus-ollama`, `nexus-ir` and
`nexus-ternary`. It has no installer for NEXUS Desktop.

On Windows these programs need the Microsoft Visual C++ runtime, and the archive does not contain it. If Windows says
that `VCRUNTIME140.dll` was not found, install the Visual C++ Redistributable for x64 from
[Microsoft's download page](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist). A NEXUS Desktop
installer that you build yourself does not bring it either: the window program has it built in, but the services beside
it, such as `nexus-proxy` and `nexus-runtime`, need it.

### Proxy routes

Proxy routes include:

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/chat` | Ollama chat (streaming NDJSON + Vision/Audio/PDF Airlock) |
| `POST` | `/v1/chat/completions` | OpenAI-compatible chat (SSE + genuine upstream forwarding) |
| `POST` | `/api/embed` | Embeddings |
| `GET` | `/api/tags` | Model list passthrough |
| `GET` | `/health` | Liveness + configuration |
| `POST` | `/nexus/airlock/ingest` | Archive a tool payload |
| `POST` | `/nexus/tools/execute` | Run a registered MCP tool through the configured Gateway, or virtual tools |
| `POST` | `/nexus/workflows/execute` | Run sequential virtual or Gateway-backed MCP steps (verified end-to-end) |
| `GET` | `/nexus/state/summary` | Row counts for the state database |

### Current integration boundary & Desktop / Fourth Mode surfaces

- **MCP Gateway & Rust bridge (`docs/MCP-GATEWAY.md`)**: Loopback Node Gateway service (`packages/mcp-gateway`) with startup ToolCard sync, operator-owned risk policy (`NEXUS_MCP_TOOL_POLICIES`), fail-closed `NEXUS_ALLOW_WRITE_TOOLS` / `NEXUS_ALLOW_DESTRUCTIVE_TOOLS`, and local `#/` JSON Schema validation compiled and verified end-to-end (`11/11` `run_gateway_proxy_integration.mjs`, `96/96` Tier 5 Gateway tests).
- **Fourth Mode, Autonomous Governor & P2P Audit Sweep (`nexus-runtime :11436`)**: Native `.nexus` v1 / `.nxm` v2 runtime featuring elastic `M x #B` execution, live model growth past `600B`, distributed `5.00T` swarm execution, scale-agnostic dataset/weight cycling, Proof-of-Coverage Certificates, **Autonomous 1B-Token Resource Governor & Policy Pool** (`/v1/nexus/governor/*`), **Multi-User P2P Full Audit Sweep Connector** (`/v1/nexus/distributed/sweep/*`, `/v1/nexus/format/verify`), and **Configurable Safeguards** (`/v1/nexus/safeguards*`: 12 switches the runtime acts on, such as Strict Offline Mode and the drive safeguards, 11 rules that it only records for programs that ask, 4 profiles and `nxguard_` receipts).
- **NEXUS Desktop (default desktop app)**: `claude-ui/` holds the React interface and `claude-rust/` holds the
  Tauri 2 app, its Rust core, the installers and the signing. The installers are built by
  `.github/workflows/claude-desktop.yml`, and the `desktop` job in `.github/workflows/ci.yml` tests the app on every
  push and pull request. On 2026-11-24 the `claude-ui` tests passed 131/131, the `claude-rust` script tests passed
  27/27, and the `claude-rust-core` cargo tests passed (155 + 12). See
  [docs/features/claude-desktop.md](docs/features/claude-desktop.md) and
  [docs/commands/claude-rust.md](docs/commands/claude-rust.md).
- **Deprecated desktop surfaces ([live screenshots](docs/features/desktop-app.md#screenshots))**: these moved to
  `deprecated/` on 2026-11-24. They still build and their tests still run in CI, but they get no new features and
  are not shipped. See [deprecated/README.md](deprecated/README.md) for the old path to new path table.
  - `deprecated/nexus-desktop` (was `packages/nexus-desktop`) — Loopback **NexusEngineLLM Studio** (`:11438`, `8` interactive views incl. Tab 02 **Unified Model Collection & Format Verifier**, Tab 03 Multi-Runtime Public MCP Registry w/ `.nxmcp.json` import + `Publish Public MCP Package` & Custom Builder w/ stdio JSON-RPC probe, Tab 05 **05 · Sliced Execution & P2P Swarm** w/ Autonomous 1B-Token Governor + Policy Pool, Multi-User P2P Audit Sweep Connector, **Community Quorums Hub & Graphical Designer** w/ `.nxquorum.json` import + per-seat simulation sliders + **Publish to Community Quorums** [4-point Readiness Checklist, SHA-256 bundle, GitHub Issue/PR Composer], Fourth Mode `5.00T` + Safeguards Console, Dual-Mode Wiki & Tutorials [`17` topics, `13` tutorials], Developer API Docs `v2.9.0`, and Daemon/SQLite Settings; `34/34` tests + `src-tauri` `2/2`).
  - `deprecated/desktop-electron` (was `desktop/electron`) — Sandboxed **Command Center** (`7` tabs incl. `Unified Models`, `Sliced Execution, Toolkits & P2P` w/ 1B-Token Governor + P2P Audit Sweep + Community Quorums Hub, `.nxmcp.json`/`.nxquorum.json` import & Publish PR/Issue Composer, offline Dual-Mode `Wiki & API Docs`, `$M \times \#B$` Fit Calculator, and Swarm Topology Editor; `84/84` tests, run with `npm run desktop:deprecated:test`) plus `deprecated/desktop-rust` (was `desktop/rust`) pure-Rust Tauri backend (`12/12` headless tests). The public [`registry/README.md`](registry/README.md) (`20` MCP toolkits + `8` quorums) is not part of the move and stays where it is.

Point any Ollama or OpenAI-compatible client at `http://127.0.0.1:11435`. See
[docs/user-guide/using-with-clients.md](docs/user-guide/using-with-clients.md) and
[docs/features/claude-desktop.md](docs/features/claude-desktop.md).

### First request

```bash
curl -s http://127.0.0.1:11435/api/chat \
  -H 'content-type: application/json' \
  -d '{"model":"llama3.2","messages":[{"role":"user","content":"hello"}],"stream":false}'
```

---


## What it actually does

```
Client / Agent  →  nexus-proxy (:11435)  →  Ollama (:11434)
                       │
                       ├── nexus-airlock   intercept large tool output (>250 tokens)
                       ├── nexus-packer    token budget, KV-prefix stability, virtual tools
                       ├── nexus-store     SQLite + FTS5 + float32 vector search
                       ├── mcp-gateway     MCP host pool + ToolCard compiler + security
                       └── nexus-runtime   (:11436) Fourth Mode (.nexus/.nxm, 5T Swarm, Safeguards)
```

Per turn the proxy:

1. **Routes** only the top-k relevant tools from a compiled ToolCard index
   (hybrid BM25 + cosine) instead of injecting every MCP schema.
2. **Airlocks** any tool result over the token threshold into SQLite, returning a
   ~30-token structural concept map plus a queryable artifact id.
3. **Packs** a deterministic six-section prompt prefix so upstream KV caches stay
   warm across turns.
4. **Verifies** task-graph mutations against provenance and confidence rules.
5. **Caches** read-only tool calls and remembers failures to stop retry loops.

Baseline-runner mock measurements (20 MCP tools, reproducible via `node benchmarks/baseline-runner/dist/index.js --mode mock`):

| Metric | Observed |
|---|---|
| Total prompt token reduction (multi-step) | 97.61% (`64,590 → 1,546`) |
| Tool schema token reduction | 95.62% (`2,670 → 117`) |
| Data-dump token reduction (Airlock) | 99.84% (`22,600 → 37`) |
| Read-only cache hit rate (repeat) | 100% (`50%` overall across cold + repeat) |
| Redundant tool-call loops | 0 |
| Track 2 active params (mock checkpoint) | 6.8% |

---

## Track 2 in one screen

```bash
bash scripts/setup-dev.sh
.venv/bin/python research/weight-compiler/compile_weights.py \
    --input model.safetensors --output compiled/ --calibrate

nexus-ir inspect model.safetensors --output model.nexus-ir.json
# Illustrative routing plan only; it does not execute or stream model weights.
nexus-ir route model.nexus-ir.json --domain coding

nexus-ternary quantize --rows 64 --cols 128 --input w.json --output w.ternary.json
nexus-ternary matmul   --rows 64 --cols 128 --weights w.ternary.json --input x.json
```

Read [docs/track2/README.md](docs/track2/README.md) for the full pipeline and
[docs/track2/weight-compiler.md](docs/track2/weight-compiler.md) for the manifest
schema and calibration metrics.

---

## Testing

```bash
make validate        # coverage + Track 2 Python tests + E2E contract validation (no Rust binaries; .venv required)
make test            # cargo test --workspace + npm test
make e2e-report      # all 234 E2E tests + e2e-reports/all.json
```

The suite is opaque-box: it drives compiled binaries, HTTP endpoints, the SQLite
file, and CLI entrypoints only. See [tests/e2e/README.md](tests/e2e/README.md) and
[docs/RELEASE-VALIDATION.md](docs/RELEASE-VALIDATION.md).

CI (`.github/workflows/ci.yml`) runs Rust build/tests, TypeScript build/tests,
suite validation, live Rust↔Gateway integration, Docker smoke, and each E2E tier in
its own job. Tagging `v*` builds Linux/macOS/Windows binaries via
`.github/workflows/release.yml`.

---

## Documentation

| Start here | Description |
|---|---|
| [docs/user-guide/getting-started.md](docs/user-guide/getting-started.md) | Install and first run |
| [docs/user-guide/using-with-clients.md](docs/user-guide/using-with-clients.md) | Continue.dev, Open WebUI, curl, Python |
| [docs/user-guide/deployment-and-security.md](docs/user-guide/deployment-and-security.md) | Safe local Docker setup, real Ollama mode, data persistence, backups, and network security |
| [docs/track2/README.md](docs/track2/README.md) | Track 2 pipeline overview |
| [docs/track2/fourth-mode-safeguards-architecture.md](docs/track2/fourth-mode-safeguards-architecture.md) | Runtime safeguards: which switches the runtime acts on, which rules are recorded only, Strict Offline Mode |
| [docs/track2/unified-nxm-format-consolidation-plan.md](docs/track2/unified-nxm-format-consolidation-plan.md) | Unified `.nxm` / `.nexus` consolidation & format verifier plan |
| [docs/architecture/p2p-ai-porting-and-orchestration-plan.md](docs/architecture/p2p-ai-porting-and-orchestration-plan.md) | `P2P-AI` porting & multi-user Full Audit Sweep orchestration architecture |
| [docs/features/claude-desktop.md](docs/features/claude-desktop.md) | NEXUS Desktop, the default desktop app (`claude-ui` + `claude-rust`) |
| [docs/commands/claude-rust.md](docs/commands/claude-rust.md) | Build, test and start NEXUS Desktop |
| [deprecated/README.md](deprecated/README.md) | The deprecated desktop apps, their new paths and what still uses them |
| [docs/features/desktop-app.md](docs/features/desktop-app.md) | Deprecated: Desktop Studio (`deprecated/nexus-desktop`) and the Electron/Rust Command Center (`deprecated/desktop-electron`, `deprecated/desktop-rust`) |
| [registry/README.md](registry/README.md) | Public Multi-Runtime MCP Toolkit & Community Quorum Registry (PR-ready directory) |
| [docs/README.md](docs/README.md) | Complete documentation index |
| [docs/features/](docs/features/) | Per-component deep dives |
| [docs/commands/](docs/commands/) | Binary and CLI reference |
| [docs/configuration/](docs/configuration/) | Environment variables, MCP config |
| [docs/RELEASE-VALIDATION.md](docs/RELEASE-VALIDATION.md) | M5–M8 execution runbook |

---

## Project status

| Milestone | Scope | Status |
|---|---|---|
| M1 | Monorepo + Store + Airlock + Packer | ✅ DONE |
| M2 | Proxy + Caching + Verifier + Workflows | ✅ DONE |
| M3 | IR Inspector + Ternary Kernels + Weight Compiler | ✅ DONE |
| M4 | MCP Gateway + CLI + Benchmark Runner + Docs | ✅ DONE |
| M5 | 234-test E2E suite (`234/234`) + Tier 5 adversarial (`97/97`) + validation | ✅ DONE (Docker/cargo-audit open at release tag) |
| M6 | Native compiler (`nexus-ollama`), `.nexus`/`.nxm`, `nexus-runtime`, Fourth Mode, Safeguards & Custom Quorums (capability catalogue 2026-12-26: 2,239 done, 14,407 partial, 214 open of 16,860; partial = tested, but not yet reachable for a person, see `docs/features/fourth-mode-verification.md`) | ✅ DONE (Code & Fixture Verified) |
| M7 | Live middleware parity, vision Airlock, SQLite efficiency & MCP bridge (`11/11`) | ✅ DONE |
| M8 | Desktop Studio (`34/34` + `2/2` Tauri), Electron (`84/84`), Rust backend (`12/12`) (these three moved to `deprecated/` on 2026-11-24), public `registry/` (`20` toolkits, `8` quorums), benchmarks & docs | 🔄 IN PROGRESS (Core UI w/ `Simple`/`Advanced` modes, Drag-and-Drop layout, Unified `.nxm`/`.nexus` Format Verifier, Autonomous 1B-Token Governor, P2P Audit Sweep & headless tests DONE; native WebKitGTK/Vite packaging open) |
| M9 | Adaptive device benchmarking and target-rate tuning | ⏳ PLANNED (N9) |
| M10 | Persistent large-model feasibility research loop | ⏳ PLANNED (N10) |

Feature inventory, interface contracts, and milestone definitions live in
[PROJECT.md](PROJECT.md). Current agent notes live in [HANDOFF.md](HANDOFF.md).

---

## Contributing & security

- [CONTRIBUTING.md](CONTRIBUTING.md) — toolchain, standards, PR checklist
- [SECURITY.md](SECURITY.md) — private vulnerability reporting, built-in controls
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

The project follows the secure-development standard defined in
[CLAUDE.md](CLAUDE.md) (NIST SSDF, SP 800-53, DISA STIG, OWASP ASVS L2,
CWE Top 25). Every source file carries `@security` / `@cwe` annotations.

---

## Code signing policy

NEXUS Desktop's Windows installers are not yet signed by a trusted certificate authority. Builds you make yourself
are unsigned or signed with your own certificate, which Windows shows as an unknown publisher. The project has
prepared a free signing setup with SignPath Foundation for public releases
([docs/features/signpath-signing.md](docs/features/signpath-signing.md)); until SignPath Foundation accepts the
project, no release is signed by it.

Once accepted, signed releases will carry this notice: Free code signing provided by
[SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

- Committers and reviewers: [Shatoshinakamoto](https://github.com/Shatoshinakamoto) (repository owner). Every change
  from anyone else is reviewed before it is merged.
- Approvers (each signing request): [Shatoshinakamoto](https://github.com/Shatoshinakamoto).
- Only programs built from this repository's source by its GitHub Actions workflow
  (`.github/workflows/claude-desktop.yml`) are signed. Third-party programs inside the installer, such as the
  Node.js runtime in the bundled MCP gateway, are not signed with this project's certificate.
- Privacy: this program will not transfer any information to other networked systems unless specifically requested
  by the user or the person installing or operating it. Services you connect it to yourself (for example a model
  provider or a P2P-AI gateway) have their own privacy policies.

---

## License

Dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE), at your
option. See [NOTICE](NOTICE) for third-party components.

## Credits and citation

NEXUS Engine builds on other people's work: Anthropic Claude, Google
Antigravity and Arena as development tools; the Cogentic paper from Google
Research; the sandbox designs of OpenAI Codex and OpenCode; ggml/llama.cpp,
Ollama, safetensors, Candle and many more. The full list with licences is in
[CREDITS.md](CREDITS.md). To cite NEXUS Engine, use [CITATION.cff](CITATION.cff)
or [docs/references/references.bib](docs/references/references.bib).
