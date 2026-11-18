# Command Reference: `nexus-cli`

- **Command Path**: `packages/nexus-cli/dist/index.js`
- **Binary Name**: `nexus-cli`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Command Documentation)

---

## Synopsis

```bash
nexus-cli [options] [command]
```

## Options

- `-V, --version`: Output the version number (`0.1.0`).
- `-h, --help`: Display help information for commands.

---

## Subcommands

### `status`
Inspects persistent SQLite database state and checks HTTP proxy connectivity.

```bash
nexus-cli status [--db <path>] [--proxy-url <url>]
```

**Options**:
- `--db <path>`: Path to SQLite state database (default: `./nexus_state.db` or `NEXUS_DB_PATH`).
- `--proxy-url <url>`: URL of proxy service (default: `http://127.0.0.1:11435`).

---

### `tools register`
Registers MCP tool definitions from a JSON file into SQLite `tool_cards`.

```bash
nexus-cli tools register -f, --file <file> [-s, --server <name>] [--db <path>]
```

**Options**:
- `-f, --file <file>`: (Required) Path to JSON tool definitions file.
- `-s, --server <name>`: Originating MCP server name (default: `custom-server`).
- `--db <path>`: Path to SQLite database file.

---

### `tools route`
Executes hybrid FTS5 BM25 + vector cosine similarity search over registered `tool_cards`.

```bash
nexus-cli tools route -q, --query <text> [-k, --top-k <n>] [--db <path>]
```

**Options**:
- `-q, --query <text>`: (Required) Natural language search query.
- `-k, --top-k <n>`: Number of ranked tools to return (default: `5`).
- `--db <path>`: Path to SQLite database file.

---

### `graph inspect`
Inspects task state graph nodes and edges stored in SQLite.

```bash
nexus-cli graph inspect [-s, --session <id>] [--db <path>]
```

**Options**:
- `-s, --session <id>`: Filter by session ID.
- `--db <path>`: Path to SQLite database file.

---

### `airlock query`
Executes structural extraction queries against raw archived payloads in Data Airlock.

```bash
nexus-cli airlock query -a, --artifact-id <id> -q, --query <query> [--db <path>]
```

**Query Formats**:
- `lines:<start>-<end>`: 1-indexed inclusive line slicing (e.g. `lines:1-25`).
- `jsonpath:<path>` or `$.path`: JSON field extraction (e.g. `$.status.items`).
- `section:<header>`: Markdown section extraction (e.g. `section:Installation`).
- `regex:<pattern>`: Safe regular expression search (capped to 256 characters).

---

### `benchmark`
Launches the comparative baseline runner benchmark.

```bash
nexus-cli benchmark [-m, --mode <mock|live>] [-o, --output <file>]
```

**Options**:
- `-m, --mode <mode>`: Benchmark mode: `mock` (default) or `live`.
- `-o, --output <file>`: Destination path for JSON report.
