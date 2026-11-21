# Feature Specification: Ollama HTTP/SSE Reverse Proxy & Verifier (`crates/nexus-proxy`)

- **Document Path**: `docs/features/nexus-proxy.md`
- **Feature ID**: `F-04`, `F-13`, `F-14`, `F-15`; planned extension `F-24` (live Ollama parity, vision and telemetry)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Feature Specification)

---

## 1. Overview

`crates/nexus-proxy` is a Rust HTTP server listening by default on `127.0.0.1:11435`. In live mode its `/api/chat` route forwards packed prompts to upstream Ollama. **The proxy's `/v1/chat/completions` currently returns a fixed synthetic response even in live mode; it is not a live inference endpoint.** `/api/embed` may silently fall back to deterministic feature-hash vectors if upstream fails. See the [deep source audit](../reports/20261120-deep-source-followup.md) before deploying or interpreting results. The separate native runtime has its own distinct endpoints.

It serves as the active execution gateway for Track 1, embedding:
1. **Deterministic Mock Ollama Mode (`--mock-ollama`)** for headless CI/CD and VM testing.
2. **Lazy Schema Expansion**: Mounts full MCP JSON schemas only when `NEED_CAPABILITY: <tag>` is detected.
3. **Tool Call Cache & Deduplication**: The virtual/mock pipeline has an exact readonly cache and in-memory idempotency/subgoal maps. Live Gateway calls bypass these maps. Current keys and expiry do not provide tenant isolation or a reliable idempotency guarantee; see the [tool-path audit](../reports/20261120-tool-path-evidence-addendum.md).
4. **Failure Memory**: Blocks some repeated broken calls; not all live Gateway error paths record failures.
5. **Verifier**: Checks a subset of argument schema constraints, trusted operator side-effect policy and certain provenance requirements before dispatch; this is not full JSON Schema validation, client authentication or tenant authorization.

---

## 2. How It Works

### Execution Pipeline

1. **Context Packing**: Intercepts chat completions, compiles Task Graph, recalls episodic memories, routes top-k ToolCards, and packs deterministic prompts.
2. **Side-Effect Safety**: Verifies calls against trusted server-side risk/grants and a limited subset of JSON Schema constraints; request approval fields are not trusted as operator grants.
3. **Caching & Airlock**: The virtual/mock pipeline caches readonly responses; live Gateway calls do not use that cache. Airlock normally archives outputs above its threshold, but execution paths fall back to raw output if archival fails.

### HTTP Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/health` | `GET` | Service liveness health check (`{"status":"ok","service":"nexus-proxy"}`) |
| `/api/chat` | `POST` | Primary Ollama chat streaming/non-streaming endpoint |
| `/v1/chat/completions` | `POST` | Synthetic fixed OpenAI-shaped response; no live upstream forwarding |
| `/api/embed` | `POST` | Embedding proxy / deterministic fallback |
| `/api/tags` | `GET` | Model catalogue discovery |
| `/nexus/airlock/ingest` | `POST` | Ingests raw tool outputs into Data Airlock |
| `/nexus/tools/execute` | `POST` | Verifier-gated tool execution pipeline |
| `/nexus/workflows/execute`| `POST` | Declarative multi-step workflow execution |
| `/nexus/state/summary` | `GET` | SQLite table counts summary |

---

## 3. How It Is Secure

- **Loopback Binding**: Default binding is restricted strictly to `127.0.0.1:11435` (`CWE-668`).
- **Side-Effect Gating**: Trusted operator policy controls write/destructive tool grants. An idempotency key is not required, and live Gateway calls do not enforce one. Subgoal deduplication in the mock/local pipeline also applies beyond readonly calls.
- **Provenance Verification**: Some fact-update paths check provenance; this is not an ownership or authenticity guarantee.
- **Security status**: The presence of policy and schema checks does not establish NIST or OWASP compliance. See the [tool-path audit](../reports/20261120-tool-path-evidence-addendum.md) for cache, persistence and error-handling limitations.

---

## 4. How to Use It

```bash
# Start nexus-proxy in mock mode for development/CI testing
nexus-proxy --host 127.0.0.1 --port 11435 --mock-ollama --db-path ./nexus_state.db

# Start proxy forwarding to live upstream Ollama
nexus-proxy --host 127.0.0.1 --port 11435 --ollama-url http://127.0.0.1:11434 --db-path ./nexus_state.db
```

---

## 5. Dependencies

- `axum`: Async Web and HTTP framework.
- `tokio`: Asynchronous runtime.
- `nexus-store`, `nexus-airlock`, `nexus-packer`: Core Track 1 crates.

---

## 6. Limitations & Known Risks

- `/api/chat` can forward to live Ollama, but `/v1/chat/completions` remains synthetic even when mock mode is disabled.
- Upstream embedding failures can silently return feature-hash vectors under the requested model name; do not mix them with real embedding indexes.
- Loopback is not authentication. Session IDs and cross-session recall are not tenant isolation; use separate trusted stores until authenticated workspace scoping exists.
- Virtual recall and artifact-query cache entries can cross sessions or outlive artifact TTL; artifact IDs do not enforce ownership. Live Gateway side effects do not have built-in idempotency. Airlock archival failure may return raw output as success.
- The built-in mock calculator is not a reliable general calculator; malformed or unsupported expressions can produce successful incorrect results. The proxy checks only a subset of JSON Schema, and task-graph updates do not enforce session ownership. See the [remediation plan](../reports/20261120-comprehensive-remediation-plan.md).

---

## 7. Troubleshooting

- **Error: `Address already in use (os error 98)`**:
  - Another process is bound to port 11435. Use `--port <free_port>` to specify an alternative port.
- **Error: `Upstream Ollama unreachable`**:
  - Verify that upstream Ollama is running on the target URL or run with `--mock-ollama`.
