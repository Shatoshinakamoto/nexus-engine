# `verify-api15-decision.py` — the template-rendering decision record, automated (`UNX-API-15`)

## Usage

```bash
python3 scripts/verify-api15-decision.py
```

Exit code 0 when every check passes, 1 otherwise. Standard library only.

## What it checks

The [decision record](../architecture/chat-template-and-tool-call-rendering.md)
states who renders chat templates and parses tool calls: the backend by default
over the `UNX-RUN-01` protocol, fixed renderers (or none) for native
components, and template text treated as untrusted input with size and time
limits. Each clause is pinned to the source that makes it true, so the
decision cannot drift away from the code:

| # | Check | Pinned to |
|---|---|---|
| 1 | The record exists and states the three clauses | decision record |
| 2 | `backend.hello` declares implemented features over protocol version 1 | `nexus-runtime/src/backend_protocol.rs` |
| 3 | `inspect_inert_chat_template` never evaluates or renders | `nexus-detect/src/ollama_store.rs` |
| 3b | The scan returns static feature names only (`Vec<&'static str>`) | `nexus-detect/src/ollama_store.rs` |
| 4 | Scan vocabulary is the fixed set `{chat, tools, thinking, insert}` | `nexus-detect/src/ollama_store.rs` |
| 5 | No template engine (minijinja/liquid/tera/handlebars/askama/jinja) in any `crates/*/Cargo.toml` | all crate manifests |
| 6 | `MAX_TEMPLATE_SCAN_BYTES = 1 MiB` scan cap (`CWE-400`) | `nexus-detect/src/ollama_store.rs` |
| 7 | Bounded linear scan (`.take(MAX_TEMPLATE_SCAN_BYTES)`), no regex on templates | `nexus-detect/src/ollama_store.rs` |
| 8 | Tool scanner: zero backtracking regexes, declared-tools allowlist (OWASP LLM07), `MAX_TOOL_DEFS`/`MAX_TOOL_CALLS_PER_TURN` caps | `nexus-runtime/src/tool_calls.rs` |
| 9 | Hostile-template containment tests exist on both arms (store scan, tool scanner) | both crates |
| 10 | Surviving template text is pinned verbatim as data in the containment test | `nexus-runtime/src/tool_calls.rs` |
| 11 | Page 09 `UNX-API-15` row carries the source-done marker naming this proof | page 09 |
| 12 | The record and this doc are indexed | docs README + record |

## Security notes

- The check is read-only over the repository tree; it runs no model code and
  touches nothing outside the workspace.
- What a conformant *backend* does inside its own process is out of scope for
  this record; the containment layers there are the supervisor (`UNX-RUN-02`),
  the sanitized child environment (`UNX-SEC-06..13`) and the memory arbiter
  (`UNX-RUN-03`). The script pins the runtime-side decision only.
