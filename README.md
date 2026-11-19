# NEXUS Engine

**Efficient local AI agents — less context bloat, smarter tool use, and a path to ternary-sparse model execution.**

NEXUS Engine is a dual-track system that makes tool-using LLMs dramatically more efficient:

- **Track 1 (NEXUS-CT Middleware)** — A high-performance Rust proxy that sits in front of Ollama. It compresses MCP tool schemas into tiny "ToolCards", intercepts large tool outputs with a Data Airlock, keeps working memory under ~500 words, and maintains a clean task graph. Result: ~90–99% reduction in prompt tokens from tools and data dumps while preserving full capability.
- **Track 2 (Weight Compiler & Ternary Runtime)** — Research track that converts existing GGUF / SafeTensors models into a sparse, 1.58-bit ternary intermediate representation (`.nexus-ir`) and runs them with specialized CPU SIMD / wgpu kernels.

The project is designed for local-first, privacy-respecting agent workflows and is currently at **v0.1.0** (Milestones 1–4 complete, Milestone 5 E2E hardening in progress).

---

## Quick Start (Track 1 – Middleware)

### Prerequisites

- Rust 1.75+ (`rustup`)
- Node.js 20+
- Ollama running locally (or use the built-in mock mode for testing)

### 1. Clone & Build

```bash
git clone https://github.com/Shatoshinakamoto/nexus-engine.git
cd nexus-engine

# Build (or use the Makefile)
cargo build --release
# make release

# Install JS dependencies (pnpm recommended)
npm install -g pnpm
pnpm install
```

### 2. Start the Proxy

```bash
# Easiest – mock mode (no GPU / no real Ollama required)
make mock-proxy
# or
NEXUS_MOCK_OLLAMA=1 ./scripts/run-proxy.sh

# Real Ollama
make proxy
# or
./scripts/run-proxy.sh
```

The proxy listens on `http://127.0.0.1:11435` and exposes Ollama-compatible endpoints:

- `POST /api/chat`
- `POST /v1/chat/completions`
- `POST /api/embed`
- `GET  /api/tags`
- `GET  /health`

### 3. Point your client at NEXUS

Any OpenAI-compatible or Ollama client can talk to the proxy instead of Ollama directly. See **[docs/user-guide/using-with-clients.md](docs/user-guide/using-with-clients.md)** for Continue.dev, Open WebUI, curl, and Python examples.

The middleware will automatically:

- Route only the top-k relevant tools
- Airlock large tool results into SQLite
- Pack a clean, deterministic context prefix
- Maintain task graph + episodic memory

---

## End-User Documentation

| Guide | Description |
|-------|-------------|
| [docs/user-guide/getting-started.md](docs/user-guide/getting-started.md) | Full install & first-run tutorial |
| [docs/user-guide/using-with-clients.md](docs/user-guide/using-with-clients.md) | Connect Continue.dev, Open WebUI, etc. |
| [docs/README.md](docs/README.md) | Complete documentation index |
| [docs/features/](docs/features/) | Deep dives into each component |
| [docs/commands/](docs/commands/) | CLI and binary reference |
| [docs/configuration/](docs/configuration/) | Environment variables & MCP server config |

---

## Architecture at a Glance

```
Client / Agent  →  nexus-proxy (:11435)  →  Ollama (:11434)
                       │
                       ├── nexus-airlock   (intercept large tool outputs)
                       ├── nexus-packer    (context budget + virtual tools)
                       ├── nexus-store     (SQLite + FTS5 + vectors)
                       └── mcp-gateway     (TypeScript MCP host + ToolCard compiler)
```

**Key wins measured in the baseline runner:**
- ≥ 90% schema token reduction (observed 97.57%)
- ≥ 85% data-dump token reduction via Airlock (observed 99.84%)
- 100% cache hits on repeated readonly tools
- Zero redundant tool-call loops (Failure Memory)

---

## Project Status

| Milestone | Scope | Status |
|-----------|-------|--------|
| M1 | Monorepo + Store + Airlock + Packer | ✅ DONE |
| M2 | Proxy + Caching + Verifier + Workflows | ✅ DONE |
| M3 | IR Inspector + Ternary Kernels + Weight Compiler | ✅ DONE |
| M4 | MCP Gateway + CLI + Benchmark Runner + Docs | ✅ DONE |
| M5 | Full E2E test suite (234 tests) + hardening | 🔄 IN PROGRESS |

See [PROJECT.md](PROJECT.md) and [HANDOFF.md](HANDOFF.md) for the complete feature inventory, interface contracts, and agent handoff notes.

---

## Development & Security

This project follows strict secure-development standards defined in [`CLAUDE.md`](CLAUDE.md) (NIST SSDF, SP 800-53, DISA STIG, OWASP ASVS L2, CWE Top 25). All new code must include security comments, parameterized queries, and documentation updates.

Common commands:

```bash
make help          # list targets
make release       # optimized build
make mock-proxy    # start in mock mode
make test-e2e-validate
```

---

## License

MIT OR Apache-2.0
