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
prose on `/api/chat` where it returned a tool call on `/v1`.

**Streamed `/api/chat` with tools (NBS-57, 2026-12-22).** A call is parsed from the whole completed turn, so a streamed
request with tools gets its answer when the turn has ended: one line with the complete `message` (text, `tool_calls` or
both), then the last line with `done_reason` and the counts. The request used to be refused. P2P-AI nodes always
stream, so every agent step on a node with a NEXUS runtime ended as an error until then.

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
| Voxtral, Ministral 3, Mistral 7B v0.3 / Nemo (Mistral tokens) | `[AVAILABLE_TOOLS][..][/AVAILABLE_TOOLS]` before the last user turn | `[TOOL_CALLS][{..}]` (v3 list), or `[TOOL_CALLS]name[ARGS]{..}` when the vocabulary has `[ARGS]`; 7B v0.3 / Nemo add `"id": "000000001"`, .. | `[TOOL_RESULTS]..[/TOOL_RESULTS]`; for 7B v0.3 / Nemo `{"content": .., "call_id": ".."}` inside | `[TOOL_CALLS]` both forms; also the attribute spelling `<tool_call name="fn" arguments={..}>` (or `arguments="{..}"`) some Mistral builds emit (PRC-19) |
| Llama 3.1 / 3.2 / 3.3 (template with JSON tools) | in the system turn: the template's own JSON-call text, the definitions as indented JSON, and one sentence on when to call (PRC-19) | `{"name": .., "parameters": ..}` | `ipython` header turn | `<\|python_tag\|>{..}`, bare `{"name", "parameters"}`, `<function=name>{..}</function>` |
| gpt-oss (Harmony) | `# Tools` with a TypeScript `namespace functions` in the developer turn (PRC-19) | `assistant to=functions.name`, `commentary` channel, `<\|constrain\|>json`, closed by `<\|call\|>` | `functions.name to=assistant` turn on `commentary` | `to=functions.name .. <\|message\|>{..}<\|call\|>` (with or without control tokens) |
| Gemma 4, Gemma 3, Granite, GLM, Phi, others | generic block | `<tool_call>` text | each renderer's tool turn | `<tool_call>` tags, bare JSON, a ```json fence, `{"tool_calls": [..]}` |

**PRC-19 details (2026-12-22).**

- *Mistral 7B v0.3* GGUFs often carry an old chat template without tools. The runtime did not recognise it and wrote
  plain `User:` / `Assistant:` lines, so the model invented the next user turn. The Mistral tool tokens in the
  vocabulary now select the model's real `[INST]` layout, for plain chats too. The system text opens the last user turn.
- *gpt-oss*: with tools the reply is opened as `<|start|>assistant` only, because a call is written on another channel
  than `final`. `<|end|>` after the `analysis` or `commentary` channel then no longer ends the reply; `<|call|>`,
  `<|return|>` and the end of `final` do. Only the final text is returned, never the reasoning. Turns without tools are
  unchanged (`final` opened directly).
- *Llama 3.1+*: `<|eom_id|>` now ends a reply. Quoted numbers and booleans (`"amount": "100"`) are unquoted when the
  schema asks for that type, for every family; the result must still pass the schema check.
- *Ollama `/api/chat`* now keeps the `tool_calls` of earlier assistant messages. They were dropped before, so the
  model saw a result without its call. It also refuses `nexus.` roles, as `/v1/chat/completions` did already.

Code: `crates/nexus-runtime/src/tool_calls.rs` (`extract_tool_calls`, `extract_native_family_calls`, `extract_tools_tag_calls`,
`extract_attr_tag_calls` (the `<tool_call name=.. arguments=..>` attribute form, PRC-19),
`format_tools_harmony`, `apply_llama3_tools`, `unquote_scalars`, `render_history_tool_calls`,
`append_history_tool_calls`, `split_rendered_history_calls`, `tools_definition_json`), `embed_rerank.rs`
(`ChatMessageCompatInput.tool_calls`, null content), `tokenizer.rs` (`tool_prompt_format`, `TOOLS_DEFINITION_ROLE`,
Hermes, Voxtral, `encode_mistral_inst_chat` and Harmony renderers, `harmony_turn_continues`), `server.rs` (which block is used).

Gemma 4's template has its own tool syntax (`<|tool>declaration:..<tool|>`, `<|tool_call>call:name{..}<tool_call|>`).
It is not rendered natively: the generic block already scored 5/5 on the task set (owner rule: build only what a
benchmark shows helps).

## 3. How it is secure

- **Allow-list, tool_choice and schema (OWASP LLM07, CWE-20):** every parsed call, in any family syntax, goes through
  `parse_tool_value`: the name must be a declared tool, a named `tool_choice` must match, and the arguments must
  pass a check against the top level of the declared JSON schema: required names, no unknown names (unless
  `additionalProperties` allows them), basic types and `enum`. Nested objects, ranges, lengths and patterns are not
  checked, so the tool must still check its own input. A call that fails is not run: it stays plain text, or is left
  out when another call in the same answer is valid.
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
curl -s localhost:11436/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model":"qwen","messages":[{"role":"user","content":"Weather in Paris?"}],
  "tools":[{"type":"function","function":{"name":"get_weather","parameters":{"type":"object",
  "properties":{"city":{"type":"string"}},"required":["city"]}}}]}'
# 2. send the call and its result back exactly as OpenAI clients do
#   {"role":"assistant","content":null,"tool_calls":[...from step 1...]},
#   {"role":"tool","tool_call_id":"call_...","content":"{\"temp_c\": 31}"}
```

The Ollama endpoint takes the same tools and answers in Ollama's shape. It works with `"stream": true` too; the answer
then comes as one line when the turn has ended, followed by the last line with the counts:

```bash
curl -s localhost:11436/api/chat -H 'Content-Type: application/json' \
  -d '{"model":"qwen2.5:0.5b-instruct","stream":false,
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
  under its real renderer); the Mistral token path is kept because it is the model's own format.
- gpt-oss 20B with the native Harmony tools does not fit in the cloud box. It was measured once on the PC (PRC-19b,
  section 8): every call and every answer was right, in one run of five tasks.
- **Llama 3.2 3B trade-off.** With its native form it calls far more reliably, but it also answers some plain
  questions with call-shaped text (section 8). The old generic block never did that, and instead refused most
  calls ("I can't access real-time data"). The wording was chosen on this one model; 3.1 8B and 3.3 70B use the
  same form and are unmeasured.
- Mistral and Harmony results are matched to calls by order, because call ids are not kept in the message text.
- With tools, both endpoints send a streamed answer only when the turn has ended, so a client sees nothing while the
  model writes. Half a call is never sent as text (CWE-20), and the whole turn passes the content gate first. The
  confidence colours (`nexus_confidence`) are left out of such a turn. Streaming without tools is unchanged.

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
- PRC-19 (2026-12-22), cloud box, CPU, release build of this change, `tool_loop_bench.py` (calls right / loop
  answers right). PC figures are the 2026-12-22 run on engine `3a67b478b`, before the change.

  | Model | PC before | Cloud after | PC after (PRC-19b, engine `5e7e037e5`) |
  |---|---|---|---|
  | Mistral 7B Instruct v0.3 Q4_K_M | 4/5, 1/3 | 5/5, 4/4 | 5/5, 4/4 |
  | Llama 3.2 3B Instruct Q4_K_M | 3/5, 2/2 | 5/5, 3/4 | 5/5, 3/4 |
  | gpt-oss 20B | 1/5, 1/1 | not run (too large) | 5/5, 4/4 |

  The PC run also asked ten plain questions with the tools on offer. No answer of Mistral or Llama was a call written as
  text. Llama made a real call that nobody needed in 3 of 10, Mistral in 1 of 10; gpt-oss was not asked. Run
  [`2026-12-22_162618Z_runtime-tools-pc_5e7e037`](../../HistoryTest/runs/2026-12-22_162618Z_runtime-tools-pc_5e7e037/RUN.md).

  Llama 3.2 3B on seven further questions that were not used to choose the wording (3 need a tool, 4 do not):
  native form 2/3 calls, 2/4 plain answers, 2/2 answers from a result; old generic block 1/3, 4/4, 1/1. On the
  seven questions used to choose it: native 3/3, 3/4, 2/3; generic 1/3, 4/4, 1/1; the template's own text alone
  3/3, 0/4, 0/3. Small sets, one run each at temperature 0. The outputs were not archived as a HistoryTest run.
- Unit tests: `cargo test -p nexus-runtime --lib -- tool harmony mistral llama chat` 98/98, including prompts
  compared with jinja2 renderings of the three models' templates (`tests/golden/tool_prompts/`).
- NR-8 Ollama `/api/chat` tool path (2026-12-20): 5 new unit tests
  (`cargo test -p nexus-runtime --lib ollama_tool_call_tests`) for the Ollama tool-call shape (arguments as an
  object, no OpenAI id/type, multiple calls, non-JSON fallback) and that `OllamaChatRequest` now deserializes
  `tools` instead of dropping them — 5/5 pass; the existing `tool_calls` suite (14/14) confirms `/v1` is unchanged
  after both endpoints moved onto the shared `inject_tools_prompt_block`.
- NBS-57 streamed `/api/chat` with tools (2026-12-22): `cargo test -p nexus-runtime --test ollama_tools_stream_http`
  over loopback HTTP: the streamed and the plain answer are equal, a call comes whole, a tool nobody declared is no
  call (run `HistoryTest/runs/2026-12-22_175010Z_runtime_7aae4f0`). With a real model behind a real P2P-AI gateway and
  node: `scripts/min_score_e2e.sh` in nexus-p2p-ide.
