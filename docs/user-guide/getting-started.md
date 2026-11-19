# Getting Started with NEXUS Engine

This guide walks a new user (or developer) from zero to a working NEXUS proxy in front of Ollama.

---

## 1. What You Need

| Requirement | Notes |
|-------------|-------|
| **Rust** 1.75+ | Install via [rustup.rs](https://rustup.rs) |
| **Node.js** 22.5+ | Required for the TypeScript MCP Gateway and CLI (native `node:sqlite`) |
| **Ollama** (optional) | Real models. You can also use mock mode for testing |
| **Git** | To clone the repository |

---

## 2. Install & Build

```bash
# Clone
git clone https://github.com/Shatoshinakamoto/nexus-engine.git
cd nexus-engine

# Rust side
cargo build --release

# TypeScript side (npm workspaces; lockfile is package-lock.json)
npm ci
npm run build
```

The release binaries will be in `target/release/`:

- `nexus-proxy`
- `nexus-ir`
- `nexus-ternary` (from the ternary-kernels crate)

---

## 3. Run the Proxy in Mock Mode (no GPU needed)

```bash
NEXUS_MOCK_OLLAMA=1 ./target/release/nexus-proxy
```

You should see the server start on `127.0.0.1:11435`.

Test it:

```bash
curl http://127.0.0.1:11435/health
```

Expected response:

```json
{"status":"ok","service":"nexus-proxy"}
```

---

## 4. Point an OpenAI-compatible client at NEXUS

Any client that can talk to Ollama or an OpenAI-compatible endpoint can use NEXUS.

**Example with curl (chat):**

```bash
curl http://127.0.0.1:11435/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "llama3.2",
    "messages": [{"role": "user", "content": "Hello from NEXUS"}],
    "stream": false
  }'
```

In mock mode the proxy returns deterministic responses so you can develop and test without a real model.

---

## 5. Using Real Ollama

1. Start Ollama normally (`ollama serve`).
2. Start NEXUS without the mock flag:

```bash
./target/release/nexus-proxy --ollama-url http://127.0.0.1:11434
```

3. Point your chat UI / agent framework at `http://127.0.0.1:11435` instead of the Ollama port.

When ToolCards have been registered in the shared SQLite store, NEXUS will:

- Compress registered MCP tool schemas into compact ToolCards
- Intercept large tool outputs (>250 tokens by default) into the Airlock
- Keep a clean working-memory window
- Maintain a task graph and episodic memory in SQLite

**MCP integration status:** a separate authenticated Node Gateway service and Rust single-tool bridge are implemented on the active work branch; configure them as described in the [MCP Gateway deployment guide](../MCP-GATEWAY.md). The Rust bridge has not yet been compiled or tested end-to-end in this workspace, and Gateway-backed sequential workflows are implemented but remain unverified. Deterministic adapters require explicit `NEXUS_MOCK_TOOLS=1` and are not live MCP execution. See the current [release checklist](../../RELEASE_CHECKLIST.md).

---

## 6. Inspect State with the CLI

```bash
# After building the TypeScript packages
node packages/nexus-cli/dist/index.js status

# Or after linking
nexus-cli status
```

Useful commands:

| Command | Purpose |
|---------|---------|
| `status` | Row counts + proxy health |
| `tools route "query"` | Test hybrid tool routing |
| `graph inspect` | View current task graph |
| `airlock query <id> lines:1-20` | Slice an airlocked artifact |

---

## 7. Next Steps

- Review [Deployment and Security](./deployment-and-security.md) before enabling real models or changing network bindings.
- Read the feature deep-dives in [`docs/features/`](../features/)
- Configure MCP servers: [`docs/configuration/mcp-servers.md`](../configuration/mcp-servers.md)
- Explore environment variables: [`docs/configuration/environment-variables.md`](../configuration/environment-variables.md)
- Run the comparative benchmark: `docs/commands/baseline-runner.md`

---

## Troubleshooting

| Problem | Likely Cause | Fix |
|---------|--------------|-----|
| `cargo build` fails | Missing system libraries | Install build-essential / Visual Studio Build Tools |
| Proxy won’t start | Port 11435 already in use | Change with `--port` or kill the other process |
| Client gets connection refused | Proxy not running or wrong host | Confirm `curl http://127.0.0.1:11435/health` |
| Real model responses empty | Ollama not running or wrong URL | Check `--ollama-url` and `ollama list` |

If you run into something not covered here, open an issue or check the living docs under `docs/`.
