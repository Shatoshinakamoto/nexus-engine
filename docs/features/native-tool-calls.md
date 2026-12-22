# Native tool calls per model family (NRT-6)

## 1. Overview

`POST /v1/chat/completions` accepts OpenAI `tools` and `tool_choice`, and returns `message.tool_calls` (or streamed
`delta.tool_calls`) with `finish_reason: "tool_calls"`. NRT-6 makes this work for whole tool **loops** with the
model families the native runtime runs, without Ollama or llama.cpp:

- the model is shown the tools in its own template's form where the runtime knows it;
- the model's own call syntax is parsed, whichever family wrote it;
- the client can send the conversation back in the exact OpenAI shape (assistant `content: null` + `tool_calls`,
  then `tool` messages with `tool_call_id`), and the model sees its earlier calls and the results.

Before NRT-6 the second request of a loop was refused at JSON parsing (`content` was a required field), so an
OpenAI client could not finish a tool loop on the native runtime.

**Ollama `/api/chat` (NR-8, 2026-12-20).** The Ollama-compatible endpoint now accepts the same `tools` (and an
optional `tool_choice`) and returns them in Ollama's own shape — `message.tool_calls: [{ "function": { "name",
"arguments": { … } } }]`, `arguments` a JSON object, `done_reason: "tool_calls"`. Both endpoints drive one audited
path: `/v1/chat/completions` and `/api/chat` share `inject_tools_prompt_block`, so the tools are positioned in the
model's template the same way, and both parse calls with the same allow-list/schema checks. Previously
`OllamaChatRequest` had no `tools` field, so a tools list sent to `/api/chat` was dropped silently (serde ignored
the unknown field) and never reached the model — the dual-engine parity gate caught Qwen2.5-0.5B-Instruct returning
prose on `/api/chat` where it returned a tool call on `/v1`. Tool calling on `/api/chat` requires `"stream": false`
(a call is parsed from the whole completed turn; a streamed request with tools is refused rather than returning a
partial call — fail-closed).

## 2. How it works

```mermaid
flowchart LR
  A[request: messages + tools] --> B[flatten_chat_messages]
  B -->|assistant tool_calls| C[render_history_tool_calls]
  B --> D{tool_prompt_format}
  D -->|Hermes| E[tools block in system turn, tags as vocab tokens]
  D -->|Mistral| F["[AVAILABLE_TOOLS] before last user turn"]
  D -->|Generic| G["[NEXUS_TOOLS] text block"]
  E & F & G --> H[native generation]
  H --> I[extract_tool_calls]
  I --> J[allow-list + tool_choice + schema check]
  J --> K[message.tool_calls]
```

| Family (template) | Tools shown as | Earlier calls shown as | Tool results shown as | Calls parsed from |
|---|---|---|---|---|
| Qwen 2.5 / Qwen3 / Qwen3.5 (ChatML with `<tools>`) | `# Tools` + `<tools>` block in the system turn, Python `json.dumps` spacing | `<tool_call>\n{"name": .., "arguments": ..}\n</tool_call>`, tags as their single vocabulary tokens | grouped `<tool_response>` user turn | `<tool_call>` tags; also `<tools>{call}</tools>` (Qwen2.5-Coder-7B writes its call in the tool-list tag, PC-NXDB-43-1; same name / argument checks) |
| Voxtral / Mistral 7B (Mistral tokens) | `[AVAILABLE_TOOLS][..][/AVAILABLE_TOOLS]` before the last user turn | `[TOOL_CALLS][{..}]` (v3 list), or `[TOOL_CALLS]name[ARGS]{..}` when the vocabulary has `[ARGS]` | `[TOOL_RESULTS]..[/TOOL_RESULTS]` | `[TOOL_CALLS]` both forms; also the attribute spelling `<tool_call name="fn" arguments={..}>` (or `arguments="{..}"`) some Mistral builds emit (PRC-19) |
| Llama 3.x | generic block | `<tool_call>` text | `ipython` header turn | `<\|python_tag\|>{..}`, bare `{"name", "parameters"}`, `<function=name>{..}</function>` |
| gpt-oss (Harmony) | generic block | `<tool_call>` text | its renderer's tool turn | `to=functions.name .. <\|message\|>{..}<\|call\|>` (with or without control tokens) |
| Gemma 4, Gemma 3, Granite, GLM, Phi, others | generic block | `<tool_call>` text | each renderer's tool turn | `<tool_call>` tags, bare JSON, a ```json fence, `{"tool_calls": [..]}` |

Code: `crates/nexus-runtime/src/tool_calls.rs` (`extract_tool_calls`, `extract_native_family_calls`, `extract_tools_tag_calls`,
`extract_attr_tag_calls` (the `<tool_call name=.. arguments=..>` attribute form, PRC-19),
`render_history_tool_calls`, `split_rendered_history_calls`, `tools_definition_json`), `embed_rerank.rs`
(`ChatMessageCompatInput.tool_calls`, null content), `tokenizer.rs` (`tool_prompt_format`, `TOOLS_DEFINITION_ROLE`,
Hermes and Voxtral renderers), `server.rs` (which block is used).

Gemma 4's template has its own tool syntax (`<|tool>declaration:..<tool|>`, `<|tool_call>call:name{..}<tool_call|>`).
It is not rendered natively: the generic block already scored 5/5 on the task set (owner rule: build only what a
benchmark shows helps).

## 3. How it is secure

- **Allow-list, tool_choice and schema (OWASP LLM07, CWE-20):** every parsed call, in any family syntax, goes through
  `parse_tool_value`: the name must be a declared tool, a named `tool_choice` must match, and the arguments must
  satisfy the declared JSON schema. Anything else stays plain text.
- **No regexes, bounded work (CWE-1333, CWE-400):** linear `str::find` scans; at most 16 calls per turn; history
  calls capped at 16 per message and 64 KiB of arguments each.
- **No forged control tokens (CWE-74, OWASP LLM01):** user text and tool output are always encoded as ordinary text;
  only the caller-written system and assistant turns may carry tool tags as vocabulary tokens (as the templates
  themselves do). The tool-definition carrier role `nexus.tools` is internal: client messages with any `nexus.` role
  are refused.
- **History validation (CWE-20):** history call names use the same character allow-list as tool definitions;
  arguments must parse as a JSON object and are re-serialised, so they cannot carry raw markup; `tool_calls` on a
  non-assistant message is refused.

## 4. How to use it

```bash
# 1. first turn: the model calls a tool
curl -s localhost:11500/v1/chat/completions -d '{"model":"qwen","messages":[{"role":"user","content":"Weather in Paris?"}],
  "tools":[{"type":"function","function":{"name":"get_weather","parameters":{"type":"object",
  "properties":{"city":{"type":"string"}},"required":["city"]}}}]}'
# 2. send the call and its result back exactly as OpenAI clients do
#   {"role":"assistant","content":null,"tool_calls":[...from step 1...]},
#   {"role":"tool","tool_call_id":"call_...","content":"{\"temp_c\": 31}"}
```

The Ollama endpoint takes the same tools (non-streamed), and answers in Ollama's shape:

```bash
curl -s localhost:11500/api/chat -d '{"model":"qwen2.5:0.5b-instruct","stream":false,
  "messages":[{"role":"user","content":"Weather in Paris?"}],
  "tools":[{"type":"function","function":{"name":"get_weather","parameters":{"type":"object",
  "properties":{"city":{"type":"string"}},"required":["city"]}}}]}'
#   -> {"message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"get_weather",
#        "arguments":{"city":"Paris"}}}]}, "done_reason":"tool_calls", ...}
```

Benchmark: `python3 -I tests/real/runtime/tool_loop_bench.py --model NAME=PATH[,MMPROJ] --out results.json`
(5 fixed tasks: four calls, three of them full call -> result -> answer loops, one question that needs no tool).

## 5. Dependencies

No new dependencies (`serde`, `serde_json`, `sha2`, `hex` as before).

## 6. Limitations & known risks

- Voxtral Mini 3B is weak at tools in either form (1/5 with the generic block and 1/5 with Mistral's own tokens
  under its real renderer); the Mistral token path is kept because it is the model's own format. A Mistral
  instruct model (7B v0.3 or newer) needs measuring on the PC.
- gpt-oss (Harmony) and Llama 3.x calls are covered by unit tests only; the models are too large for the cloud box
  (PC pass).
- Streaming on `/v1/chat/completions` returns tool calls when the turn ends (the turn is buffered), as before. On
  the Ollama `/api/chat` endpoint, a request that carries tools must be non-streamed (`"stream": false`); a streamed
  request with tools is refused rather than streaming a partial or wrong call (NR-8). Plain streaming without tools
  is unchanged on both.

## 7. Troubleshooting

- `only assistant messages may carry tool_calls`: a `tool_calls` field was sent on a user/tool/system message.
- `an assistant tool_call's arguments are not JSON`: `function.arguments` must be a JSON object or a string holding
  one.
- The model answers in text instead of calling: check `tool_choice` and that the tool names match; small models
  may still decline (see the benchmark).

## 8. Test evidence

- Unit tests (parsers, history rendering, Hermes and Voxtral renderers, forged tokens):
  [`2026-12-07_220317Z_runtime-tool-calls_3ba26a2`](../../HistoryTest/runs/2026-12-07_220317Z_runtime-tool-calls_3ba26a2/RUN.md)
- Real OpenAI tool loop on Qwen 2.5 0.5B (3/3):
  [`2026-12-07_220317Z_runtime-tool-calls_3ba26a2-2`](../../HistoryTest/runs/2026-12-07_220317Z_runtime-tool-calls_3ba26a2-2/RUN.md)
- Per-family task set (calls right / loop answers right): Qwen 2.5 0.5B 5/5, 4/4; Qwen3.5 0.8B 5/5, 4/4; Gemma 4
  E2B 5/5, 4/4; Voxtral Mini 3B 1/5, 0/1
  [`2026-12-07_223048Z_runtime-tool-bench_3ba26a2`](../../HistoryTest/runs/2026-12-07_223048Z_runtime-tool-bench_3ba26a2/RUN.md)
- NR-8 Ollama `/api/chat` tool path (2026-12-20): 5 new unit tests
  (`cargo test -p nexus-runtime --lib ollama_tool_call_tests`) for the Ollama tool-call shape (arguments as an
  object, no OpenAI id/type, multiple calls, non-JSON fallback) and that `OllamaChatRequest` now deserializes
  `tools` instead of dropping them — 5/5 pass; the existing `tool_calls` suite (14/14) confirms `/v1` is unchanged
  after both endpoints moved onto the shared `inject_tools_prompt_block`.
