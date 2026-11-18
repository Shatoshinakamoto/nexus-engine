# Feature Specification: Ollama HTTP/SSE Reverse Proxy & Verifier (`crates/nexus-proxy`)

- **Document Path**: `docs/features/nexus-proxy.md`
- **Feature ID**: `F-04`, `F-13`, `F-14`, `F-15`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Feature Specification)

---

## 1. Overview

`crates/nexus-proxy` is a high-speed Rust HTTP and Server-Sent Events (SSE) reverse proxy listening on `127.0.0.1:11435` and forwarding packed prompts to upstream Ollama on `127.0.0.1:11434` (`/api/chat`, `/v1/chat/completions`, `/api/embed`, `/api/tags`, `/health`).

It serves as the active execution gateway for Track 1, embedding:
1. **Deterministic Mock Ollama Mode (`--mock-ollama`)** for headless CI/CD and VM testing.
2. **Lazy Schema Expansion**: Mounts full MCP JSON schemas only when `NEED_CAPABILITY: <tag>` is detected.
3. **Tool Call Cache & Deduplication**: Exact (`tool_name + SHA-256 args_hash`) and semantic caching strictly for `readonly` tools, with idempotency keys for `write`/`destructive` tools.
4. **Failure Memory**: Halts runaway model retry loops on broken calls.
5. **Verifier**: Enforces schema compliance, side-effect permissions, and provenance verification on summarized facts (`EC-05`).

---

## 2. HTTP Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/health` | `GET` | Service liveness health check (`{"status":"ok","service":"nexus-proxy"}`) |
| `/api/chat` | `POST` | Primary Ollama chat streaming/non-streaming endpoint |
| `/v1/chat/completions` | `POST` | OpenAI-compatible chat completion proxy |
| `/api/embed` | `POST` | Embedding proxy / deterministic fallback |
| `/api/tags` | `GET` | Model catalogue discovery |
| `/nexus/airlock/ingest` | `POST` | Ingests raw tool outputs into Data Airlock |
| `/nexus/tools/execute` | `POST` | Verifier-gated tool execution pipeline |
| `/nexus/workflows/execute`| `POST` | Declarative multi-step workflow execution |
| `/nexus/state/summary` | `GET` | SQLite table counts summary |

---

## 3. How It Is Secure

- **Loopback Binding**: Default binding is restricted strictly to `127.0.0.1:11435` (`CWE-668`).
- **Side-Effect Gating**: Only `readonly` tools may be cached; `write` and `destructive` tools require idempotency tokens or human approval boundaries (`CWE-284`).
- **Provenance Verification**: Rejects summarized `Fact` nodes lacking valid `source_artifact_id` / `provenance_id` (`CWE-345`, `EC-05`).
