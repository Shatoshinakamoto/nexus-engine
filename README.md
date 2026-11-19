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

# Build the Rust workspace
cargo build --release

# Install JS dependencies (pnpm recommended)
npm install -g pnpm
pnpm install
```

### 2. Start the Proxy (Mock Mode – no GPU required)

```bash
# Deterministic mock Ollama for testing / CI
NEXUS_MOCK_OLL=1 ./target/release/nexus-proxy

# Or point at a real Ollama instance
# ./target/release/nexus-proxy --ollama-url http://127.0.0.1:11434
```

The proxy listens on `http://127.0.0.1:11435` and exposes Ollama-compatible endpoints:

- `POST /api/chat`
- `POST /v1/chat/completions`
- `POST /api/embed`
- `GET  /api/tags`
- `GET  /health`

### 3. Point your client at NEXUS

Any OpenAI-compatible or Ollama client can talk to the proxy instead of Ollama directly. The middleware will automatically:

- Route only the top-k relevant tools
- Airlock large tool results into SQLite
- Pack a clean, deterministic context prefix
- Maintain task graph + episodic memory

---

## End-User Documentation

| Guide | Description |
|-------|-------------|
| [docs/README.md](docs/README.md) | Full documentation index |
| [docs/user-guide/getting-started.md](docs/user-guide/getting-started.md) | Step-by-step tutorial (coming in this release) |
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

See [PROJECT.md](PROJECT.md) for the complete feature inventory and interface contracts.

---

## Development & Security

This project follows strict secure-development standards defined in [`CLAUDE.md`](CLAUDE.md) (NIST SSDF, SP 800-53, DISA STIG, OWASP ASVS L2, CWE Top 25). All new code must include security comments, parameterized queries, and documentation updates.

---

## License

MIT OR Apache-2.0

---

**Next steps for contributors / agents:**  
See the handoff notes at the bottom of [PROJECT.md](PROJECT.md).
