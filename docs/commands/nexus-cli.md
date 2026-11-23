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

### `tools catalog`
Browses the public GitHub-attached MCP toolkit catalog (`registry/mcp-toolkits.json`) spanning `npx`, `uvx`, `npm`, `python`, `docker`, and native `binary` servers while probing whether the required local runtime binary exists on `PATH`.

```bash
nexus-cli tools catalog [--runtime <rt>] [--query <text>] [--registry <path>] [--json]
```

---

### `tools add`
Configures a popular preset (`--preset filesystem`, `fetch-uvx`, `github-docker`, etc.) or custom multi-runtime MCP server (`--runtime npx|uvx|npm|python|docker|binary`), outputs hardened `NEXUS_MCP_SERVERS` / `NEXUS_MCP_ALLOWED_TOOLS` Gateway env JSON (rejecting shell metacharacters), optionally exports a stripped PR snippet for `registry/mcp-toolkits.json`, and optionally compiles starter `ToolCard` rows into SQLite (`--register-sqlite`).

```bash
nexus-cli tools add --preset filesystem --register-sqlite --out-gateway ./gateway-env.json
nexus-cli tools add --name my_py_mcp --runtime uvx --command uvx --args "mcp-server-time" --export-public ./pr-pack.json
```

---

### `registry generate`
Validates toolkit and community quorum schemas (`registry/mcp-toolkits.json` and `registry/community-quorums.json`) against shell-metacharacter and credential-leakage rules and regenerates `registry/README.md`.

```bash
nexus-cli registry generate [--check] [--merge <file>]
```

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
Measures real streaming HTTP requests to running local Ollama-compatible endpoints.
It does not start services or establish that real inference happened. Requires a
built CLI in the repository checkout, Python 3, and `scripts/benchmark-http.py`;
set `NEXUS_PYTHON` to a Python executable if the default (`python3`, or `python`
on Windows) is not appropriate. It invokes the script without a shell.

```bash
printf 'Explain why the sky is blue.' | nexus-cli benchmark \
  --endpoint direct,http://127.0.0.1:11434,llama3.2:1b \
  --endpoint proxy,http://127.0.0.1:11435,llama3.2:1b \
  --prompt-stdin --warmups 1 --repetitions 3 --output ./local-reports/http.json
```

**Options**:
- `-m, --mode <live|mock>`: `live` (default) uses HTTP; `mock` explicitly runs the separately built synthetic comparative demonstration, not a measurement. The change of default is intentional.
- `--endpoint <NAME,ORIGIN,MODEL>`: Repeat 1–8 times with unique names and loopback-only origins. Split occurs on the first two commas; model names may contain commas.
- Exactly one of `--prompt <text>` or `--prompt-stdin` is required in live mode. Stdin avoids exposing the prompt in arguments and shell history.
- `-o, --output <file>`: Required in live mode, resolved relative to the caller's working directory. Existing paths are refused unless `--overwrite` is supplied; no-clobber requires filesystem hard-link support. Mock mode retains the baseline runner's output behavior.
- `--expected <text>`: Optional trimmed exact-output check; this value is exposed in arguments.
- `--tokens <n>`, `--seed <n>`, `--warmups <n>`, `--repetitions <n>`, `--timeout <seconds>`: Workload controls; timeout bounds socket operations, not total execution time.
- `--request-deadline <seconds>`: Optional per-request worker deadline for chat and catalog checks (0.1–3600); it does not bound the entire run or guarantee upstream cancellation.
- `--include-text`: Save raw prompt and outputs; default reports contain hashes, not raw text. Hashes can still reveal predictable content; server-reported metadata may also be sensitive.
- `--require-stable-catalog`: Compare each endpoint's reported `/api/tags` model entry before and after requests; fail the run on mismatch or check failure. This does not independently verify identity or equivalence.
- `--require-response-model`: Require the final stream event and every event that supplies a model name to exactly match the requested identifier. This checks server-reported strings, not identity.
- `--overwrite`: Permit replacement of an existing live report.

Errors and mismatches return nonzero, with a partial or failed report if a run
started. HTTP response timings and server-reported token counts do not prove
model identity, equivalent workloads, quality, GPU execution or speedup; older
or unmarked mocks may be indistinguishable. Review privacy, metrics and remaining
limitations in the [HTTP measurement reference](benchmark-http.md). The
planned live MCP/tool comparative benchmark is not implemented.
