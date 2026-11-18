# Command Reference: `nexus-proxy`

- **Command Path**: `target/debug/nexus-proxy` or `target/release/nexus-proxy`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Command Documentation)

---

## Synopsis

```bash
nexus-proxy [options]
```

## Description

High-performance Rust Axum reverse proxy connecting frontends and client tools to upstream Ollama with Data Airlock, hybrid tool routing, caching, and verifier enforcement.

## Options

- `--host <ip>`: Local interface address to bind to (default: `127.0.0.1`).
- `--port <u16>`: TCP port to listen on (default: `11435`).
- `--ollama-url <url>`: Target upstream Ollama service URL (default: `http://127.0.0.1:11434`).
- `--db-path <path>`: SQLite database file (default: `./nexus_state.db`).
- `--token-budget <usize>`: Active Working Memory token budget (default: `2048`).
- `--airlock-threshold <usize>`: Token threshold for tool output interception (default: `250`).
- `--top-k-tools <usize>`: Number of ToolCards injected per turn (default: `5`).
- `--mock-ollama`: Enables deterministic mock Ollama engine for headless testing without GPU.
