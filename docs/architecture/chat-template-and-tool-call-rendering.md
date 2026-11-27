# Decision record: who renders chat templates and parses tool calls (`UNX-API-15`)

Status: recorded 2026-11-26. Dependencies: `UNX-RUN-01` (backend protocol),
`UNX-RUN-13` (the inert template scan). Runnable proof:
[`scripts/verify-api15-decision.py`](../../scripts/verify-api15-decision.py)
([command doc](../commands/verify-api15-decision.md)) pins every clause of this
record to the source that makes it true.

## The decision

1. **The backend renders chat templates and parses tool calls, by default.**
   A backend loaded over the `UNX-RUN-01` protocol owns its own chat
   templating and tool-call syntax: the handshake (`backend.hello`,
   protocol version 1) declares the features the backend actually implements,
   so templating and tool parsing are capabilities of the backend, not
   assumptions of the runtime. The runtime forwards message turns and receives
   completions; it never re-implements a backend's template dialect.

2. **Native components get fixed renderers - or better, none.** NEXUS's
   native `.nexus`/`.nxm`/Ollama-store components never render template text
   at all: the Ollama store layer runs the inert static scan
   `nexus_detect::ollama_store::inspect_inert_chat_template` (`UNX-RUN-13`),
   which answers with fixed feature names from the set `{chat, tools,
   thinking, insert}` and keeps nothing derived from the template text.
   There is no Jinja/Liquid/Tera/Handlebars/Askama engine anywhere in the
   workspace dependency tree. Tool-call parsing for the OpenAI-compatible
   surface is the fixed linear scanner `nexus_runtime::tool_calls`
   (`extract_tool_calls`): zero regexes, a declared-tools allowlist
   (OWASP LLM07), and bounded caps (`MAX_TOOL_DEFS`, `MAX_TOOL_CALLS_PER_TURN`).

3. **Template text is untrusted input with size and time limits.** The scan
   cap is `MAX_TEMPLATE_SCAN_BYTES = 1 MiB` (`CWE-400`): a longer template is
   truncated at the cap, so even a multi-gigabyte hostile blob cannot grow the
   work. The time limit is structural: the scan is linear over a fixed
   pattern set and the tool scanner is a linear tag/brace parser with zero
   backtracking regexes (`CWE-1333`), so worst-case work is bounded by input
   size - there is no code path that evaluates attacker-controlled logic.
   Text that survives (for example template syntax inside a valid JSON
   argument) travels verbatim as data, never as rendered output.

## Why

A chat template is a program in a template dialect, and model repositories
publish thousands of them. Rendering one inside NEXUS would make the runtime
an interpreter of attacker-controlled logic (SSTI, `jndi:` lookups,
`__class__.__mro__` escapes). The backend that ships with a model is the one
party that knows the dialect; everyone else should treat the template as
data. This is the same boundary `UNX-RUN-13` proved for the GGUF and Ollama
store readers, extended into an explicit rule for the backend protocol.

## Containment in tests

- `nexus_detect::ollama_store` - `known_template_injection_patterns_are_harmless`:
  `self.__init__`, `__class__.__mro__`, `constructor.__globals__`,
  `{% include '/etc/passwd' %}`, `{% import os %}`, SSTI `{{ 7*7 }}`,
  `map('system')`, `${jndi:...}` all answer with fixed feature names and
  nothing derived from the template text survives.
- `nexus_runtime::tool_calls` -
  `hostile_template_text_is_contained_by_the_tool_scanner`: template payloads
  in tool-call blocks are refused (arguments must be a JSON object), undeclared
  tool names are dropped, template text inside a valid argument travels
  verbatim as data, and with no tools declared the raw text is returned
  untouched. `extracts_tagged_and_raw_json_tool_calls_and_rejects_undeclared_tools`
  pins the allowlist rule.
- `scripts/verify-api15-decision.py` re-proves the structural facts without a
  Rust toolchain: no template engine in any `Cargo.toml`, the 1 MiB cap, the
  fixed feature-name set, the allowlist and caps, and the handshake-declares-
  features clause of the `UNX-RUN-01` protocol.

## What is not established

- A backend may render *its own* template with *its own* engine; this record
  does not bound what a conformant backend does inside its own process - the
  supervisor (`UNX-RUN-02`), the sanitized child environment (`UNX-SEC-06..13`)
  and the memory arbiter (`UNX-RUN-03`) are the containment layers there.
- The live routing of a templated request to a backend that declared the
  `chat-template` feature remains open with the engine wiring (`UNX-RUN-05`).
