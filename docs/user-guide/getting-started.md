# Getting Started with NEXUS Engine

This guide walks a new user (or developer) from zero to a working NEXUS proxy in front of Ollama.

---

## 1. What You Need

| Requirement | Notes |
|-------------|-------|
| **Rust** 1.95+ | Install [rustup](https://rustup.rs). It installs the release that `rust-toolchain.toml` pins on the first `cargo` call |
| **Node.js** 22.13+ (in the 23 line 23.4+) | Required for the TypeScript MCP Gateway and CLI. From these versions on `node:sqlite` works without a flag |
| **Microsoft Visual C++ runtime** (Windows only) | The programs need its `VCRUNTIME140.dll`. Install the x64 [Visual C++ Redistributable](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist) if it is missing |
| **Ollama** (optional) | Real models. You can also use mock mode for testing |
| **Git** | To clone two repositories: this one and [nexus-database](https://github.com/Shatoshinakamoto/nexus-database), which two crates use by path |

---

## 2. Install & Build

```bash
# Clone both, side by side
git clone https://github.com/Shatoshinakamoto/nexus-database.git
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
- `nexus-runtime`
- `nexus-ollama`
- `nexus-ir`
- `nexus-ternary` (from the ternary-kernels crate)

You can also download these five programs without building them, from the
[releases page](https://github.com/Shatoshinakamoto/nexus-engine/releases) (pre-releases for Windows x64, Linux x64 and
macOS on Apple silicon). The Windows archive does not contain the Microsoft Visual C++ runtime named in section 1. A
NEXUS Desktop installer that you build yourself does not bring it either: the window program has it built in, but the
services beside it, such as `nexus-proxy` and `nexus-runtime`, need it.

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

The proxy's OpenAI-shaped chat route (`/v1/chat/completions`) returns a labeled synthetic fixture in mock mode (as started above). In live mode it forwards the request to the OpenAI-compatible endpoint (`/v1/chat/completions`) of the server that has the model: the NEXUS runtime, when the proxy was started with `--runtime-url` and the runtime lists the model, and Ollama otherwise. It fails closed with HTTP 502 when that server cannot be reached or answers with an error. Unit tests in `crates/nexus-proxy/src/routes/chat.rs` cover both paths against a stub server; `/api/chat` remains the most tested path with live Ollama, so verify each client's required features before relying on them. (Corrected 2026-11-23: this guide used to say that live mode returns HTTP 501. Live forwarding was added on 2026-11-22.) See the [source audit](../reports/20261120-deep-source-followup.md).

**Example with curl (synthetic chat):**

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

To use the models of the native NEXUS runtime too, start the runtime first and give the proxy its address. The proxy
then sends a chat to the runtime when the runtime lists the model, and to Ollama otherwise:

```bash
./target/release/nexus-runtime serve --models-dir ~/models   # listens on 127.0.0.1:11436
./target/release/nexus-proxy --ollama-url http://127.0.0.1:11434 --runtime-url http://127.0.0.1:11436   # in a second terminal
```

3. Point your chat UI / agent framework at `http://127.0.0.1:11435` instead of the Ollama port.

When ToolCards have been registered in the shared SQLite store, NEXUS will:

- Compress registered MCP tool schemas into compact ToolCards
- Intercept large tool outputs (>250 tokens by default) into the Airlock
- Keep a clean working-memory window
- Maintain a task graph and episodic memory in SQLite

**MCP integration status:** a separate authenticated Node Gateway and Rust bridge support single-tool calls and sequential workflows; configure them using the [MCP Gateway deployment guide](../MCP-GATEWAY.md). A later Windows bundle reports a six-case Rust↔Gateway smoke including a workflow on a heavily modified checkout; it is not clean-revision verification of this branch or production readiness. Deterministic adapters require `NEXUS_MOCK_TOOLS=1` and are not live MCP execution. Read the [remediation plan](../reports/20261120-comprehensive-remediation-plan.md) and [release checklist](../../RELEASE_CHECKLIST.md).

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
| `cargo` stops with "failed to load manifest for dependency `nxdb`" | The folder `nexus-database` is not beside `nexus-engine` | Clone it there (section 2) |
| A crate stops with "signal: 9, SIGKILL" | Not enough memory: `nexus-runtime` alone needs about 7 GB in a release build | Build with `cargo build --release -j 1`, or close other programs |
| `cargo build` fails | Missing system libraries | Install build-essential / Visual Studio Build Tools |
| Windows says that `VCRUNTIME140.dll` was not found | The Microsoft Visual C++ runtime is not installed | Install the x64 [Visual C++ Redistributable](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist), then start the program again |
| Proxy won’t start | Port 11435 already in use | Change with `--port` or kill the other process |
| Client gets connection refused | Proxy not running or wrong host | Confirm `curl http://127.0.0.1:11435/health` |
| Real model responses empty | Ollama not running or wrong URL | Check `--ollama-url` and `ollama list` |
| A chat with a model of the runtime answers HTTP 502 | The proxy does not know the runtime, so it asked Ollama | Start the proxy with `--runtime-url http://127.0.0.1:11436` and check that `curl http://127.0.0.1:11435/v1/models` lists the model |

If you run into something not covered here, open an issue or check the living docs under `docs/`.
