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

**Status:** `v0.1.0` pre-release — Milestones 1–4 complete, Milestone 5 (E2E
hardening across 234 tests) in progress.

**Overview site:** <https://nexus-engine-docs-sigma.vercel.app> — a static
summary of both tracks, the 5-stage request path and the test tiers
(source: [`site/`](site/)).

---

## Quick start

### Option A — container (fastest)

```bash
git clone https://github.com/Shatoshinakamoto/nexus-engine.git
cd nexus-engine

docker compose up --build          # mock upstream, no model needed
curl -s localhost:11435/health
```

With a real local model:

```bash
NEXUS_MOCK_OLLAMA=0 docker compose --profile ollama up --build
docker compose exec ollama ollama pull llama3.2
```

### Option B — native

Prerequisites: **Rust 1.75+**, **Node.js 22.5+** (native `node:sqlite`),
**Python 3.10+** (tests and Track 2).

```bash
git clone https://github.com/Shatoshinakamoto/nexus-engine.git
cd nexus-engine

bash scripts/setup-dev.sh          # npm workspaces, TS build, .venv, validation
cargo build --release --workspace

# Mock mode — no Ollama, no GPU
make mock-proxy

# Real Ollama at 127.0.0.1:11434
make proxy
```

The proxy listens on `http://127.0.0.1:11435` and speaks Ollama and
OpenAI-compatible protocols:

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/chat` | Ollama chat (streaming NDJSON) |
| `POST` | `/v1/chat/completions` | OpenAI-compatible chat (SSE) |
| `POST` | `/api/embed` | Embeddings |
| `GET` | `/api/tags` | Model list passthrough |
| `GET` | `/health` | Liveness + configuration |
| `POST` | `/nexus/airlock/ingest` | Archive a tool payload |
| `POST` | `/nexus/tools/execute` | Execute a routed tool via the gateway |
| `POST` | `/nexus/workflows/execute` | Run a declarative workflow |
| `GET` | `/nexus/state/summary` | Row counts for the state database |

Point any Ollama or OpenAI-compatible client at it. See
[docs/user-guide/using-with-clients.md](docs/user-guide/using-with-clients.md).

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
                       └── mcp-gateway     MCP host pool + ToolCard compiler + security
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

Baseline-runner measurements (20 MCP tools, reproducible via `nexus-benchmark`):

| Metric | Observed |
|---|---|
| Tool schema token reduction | 97.57% |
| Data-dump token reduction (Airlock) | 99.84% |
| Read-only cache hit rate | 100% |
| Redundant tool-call loops | 0 |

---

## Track 2 in one screen

```bash
bash scripts/setup-dev.sh
.venv/bin/python research/weight-compiler/compile_weights.py \
    --input model.safetensors --output compiled/ --calibrate

nexus-ir inspect model.safetensors --output model.nexus-ir.json
nexus-ir route model.nexus-ir.json --domain coding

nexus-ternary quantize --rows 64 --cols 128 --input w.json --output w.ternary.json
nexus-ternary matmul   --rows 64 --cols 128 --weights w.ternary.json --input x.json
```

Read [docs/track2/README.md](docs/track2/README.md) for the full pipeline and
[docs/track2/weight-compiler.md](docs/track2/weight-compiler.md) for the manifest
schema and calibration metrics.

---

## Desktop Command Center

`desktop/` holds the product UI in two shells that share one contract:

| Shell | Status | Stack |
|---|---|---|
| [`desktop/electron`](desktop/electron/) | **shipping** — 68 `node:test` cases | Electron 33 + vanilla ES2022 |
| [`desktop/rust`](desktop/rust/) | scaffold, not yet compiled | Tauri 2 + React 18 + TypeScript |

Five sections: **Overview** (supervisor, health, logs), **Models** (scan every
local `.gguf` / `.safetensors` / `.nexus`, filter by convertibility, browse and
plan pulls from Ollama / Hugging Face / Mamba / ternary), **Swarm graph** (MoE
router, cluster shard, conversion, runtime and OpenAI-compatible sink nodes with
sliders, selects and toggles), **Chat** (proxy chat, tool execution, airlock
ingest) and **Settings**.

```bash
npm --prefix desktop/electron install     # Electron dev dependency
npm --prefix desktop/electron start       # launches, supervises nexus-proxy
npm --prefix desktop/electron test        # 68 tests, no display needed

# preview the same UI in a browser with demo data
python3 -m http.server 8090 --directory desktop/electron/src/renderer
# http://127.0.0.1:8090/preview.html
```

The renderer is sandboxed (`contextIsolation`, `sandbox`, no `nodeIntegration`,
CSP `default-src 'none'`), talks to the main process through an allow-listed
`contextBridge`, and never opens a socket. Details:
[desktop/README.md](desktop/README.md) ·
[docs/features/desktop-app.md](docs/features/desktop-app.md) ·
[roadmap](docs/roadmap/NXLLM-ROADMAP.md).

---

## Testing

```bash
make validate        # scope coverage audit + E2E suite contract validation (no binaries)
make test            # cargo test --workspace + npm test + desktop tests
make desktop-test    # node --test desktop/electron/test/*.test.js (no Electron download)
make coverage        # every F-01…F-21 scope must have docs + tests
make e2e-report      # all 234 E2E tests + e2e-reports/all.json
```

`python3 scripts/coverage-audit.py` cross-checks [`PROJECT.md`](PROJECT.md), the
`docs/` tree, `tests/e2e/`, `desktop/electron/test/`, the Axum router and the CLI command
table, then writes [`docs/COVERAGE.md`](docs/COVERAGE.md). CI runs it with
`--check`, so a feature that loses its docs or tests fails the build.

The suite is opaque-box: it drives compiled binaries, HTTP endpoints, the SQLite
file, and CLI entrypoints only. See [tests/e2e/README.md](tests/e2e/README.md) and
[docs/RELEASE-VALIDATION.md](docs/RELEASE-VALIDATION.md).

CI (`.github/workflows/ci.yml`) runs Rust build/tests, TypeScript build/tests,
suite validation, and each E2E tier in its own job. Tagging `v*` builds
Linux/macOS/Windows binaries via `.github/workflows/release.yml`.

---

## Documentation

| Start here | Description |
|---|---|
| [docs/user-guide/getting-started.md](docs/user-guide/getting-started.md) | Install and first run |
| [docs/user-guide/using-with-clients.md](docs/user-guide/using-with-clients.md) | Continue.dev, Open WebUI, curl, Python |
| [docs/track2/README.md](docs/track2/README.md) | Track 2 pipeline overview |
| [docs/README.md](docs/README.md) | Complete documentation index |
| [docs/features/](docs/features/) | Per-component deep dives |
| [docs/features/desktop-app.md](docs/features/desktop-app.md) | Desktop Command Center (F-21–F-23) |
| [docs/roadmap/NXLLM-ROADMAP.md](docs/roadmap/NXLLM-ROADMAP.md) | Unified conversion roadmap |
| [docs/COVERAGE.md](docs/COVERAGE.md) | Generated scope-coverage matrix |
| [docs/commands/](docs/commands/) | Binary and CLI reference |
| [docs/configuration/](docs/configuration/) | Environment variables, MCP config |
| [docs/RELEASE-VALIDATION.md](docs/RELEASE-VALIDATION.md) | M5 execution runbook |
| [site/](site/) | Static landing page and its Vercel deployment notes |

---

## Project status

| Milestone | Scope | Status |
|---|---|---|
| M1 | Monorepo + Store + Airlock + Packer | ✅ DONE |
| M2 | Proxy + Caching + Verifier + Workflows | ✅ DONE |
| M3 | IR Inspector + Ternary Kernels + Weight Compiler | ✅ DONE |
| M4 | MCP Gateway + CLI + Benchmark Runner + Docs | ✅ DONE |
| M5 | 234-test E2E suite + release hardening | 🔄 IN PROGRESS |
| M6 | Desktop Command Center (`desktop/`) | ✅ DONE |
| M7 | Model catalog + swarm topology editor | 🔄 IN PROGRESS |
| M8 | Adaptive hardware benchmarking & target-rate tuning (planned) | ⏳ PLANNED |
| M9 | Persistent feasibility research loop for the large-model / low-resource north star | ⏳ PLANNED |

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

## License

Dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE), at your
option. See [NOTICE](NOTICE) for third-party components.
