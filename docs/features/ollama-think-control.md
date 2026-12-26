# Ollama `think` reasoning control (`/api/chat`)

## Overview
A reasoning model (Qwen3 / Qwen3.5, DeepSeek-R1 distills, GLM-4.5+ and kin) normally emits a `<think> … </think>`
block before its answer. Ollama lets a client turn that off per request with `"think": false`. NEXUS's Ollama
endpoint `POST /api/chat` previously had **no `think` field**: a client that sent `think: false` was ignored
(serde dropped the unknown key), and the runtime still produced a (often empty) `<think></think>` prefix that the
client — or the P2P-AI parity gate — had to strip. This feature honours `think` **server-side**, so the model
genuinely produces no reasoning when it is turned off.

This completes the `NR-8` parity work (`native-tool-calls.md`). The P2P-AI parity gate confirmed the gap on the
owner's PC: with `--think off` a Qwen3.5 run only scored because the gate stripped the leaked block.

## How it works
```
POST /api/chat  { ..., "think": false }
        │
        ▼
handle_api_chat ── parse_ollama_think(req.think) ─► Option<bool>  (false = off; true / "low"/"medium"/"high" = on)
        │
        ▼ (on the blocking generation thread, beside the response-format and adapter guards)
tokenizer::ChatmlThinkGuard::set(Some(false))      // request-scoped thread-local
        │
        ▼
Tokenizer::encode_chatml_chat ─► chatml_generation_extra_ids()
        │   reads the thread-local; when it is Some(false) and the model's chat template reacts to
        │   enable_thinking=false, the generation prefix becomes the template's closed block
        ▼
prompt ends:  <|im_start|>assistant\n<think>\n\n</think>\n\n     ← closed block is in the PROMPT
        │
        ▼
the model continues after an already-closed think block ⇒ no reasoning in the OUTPUT
```

The no-thinking prefix is learned once per model by rendering its own chat template with `enable_thinking=false`
in a sandbox (`chatml_probe`, `ChatmlProbe::generation_extra_no_thinking`, feature `chat-template-fidelity.md`).
The request-scoped thread-local (`ChatmlThinkGuard`) follows the same pattern already used for the OpenAI
`response_format` constraint (`json_constraint::ConstraintGuard`) and the request LoRA adapter
(`adapter_library::RequestAdapterGuard`), so **no generation entry point needs a new parameter**.

Accepted `think` shapes (`parse_ollama_think`, lenient — never an error):

| Request value | Mode | Effect |
|---|---|---|
| `false` | off | prompt carries the closed `<think></think>` block; model does not reason |
| `true`, `"low"`, `"medium"`, `"high"` | on | model's default reasoning (effort levels not yet differentiated) |
| absent, `null`, other types | default | unchanged behaviour |

## How it is secure
- **Honest, not cosmetic.** Reasoning is suppressed by controlling the *prompt* the model sees, not by deleting a
  block from output the model already generated. The runtime never presents a stripped answer as if the model had
  not reasoned.
- **No prompt injection (CWE-74).** The `think` value is a bool/string from the request that only *selects* between
  two prefixes the model's own template authored; it is never concatenated into the prompt as text. `chatml_probe`
  admits only reasoning markers and whitespace (≤ 64 bytes) as a generation prefix.
- **No cross-request state leak (CWE-668).** `ChatmlThinkGuard` restores the previous thread-local value on drop,
  so a worker thread reused for the next request is never left in think-off.
- **Fail safe.** A model whose template does not react to `enable_thinking=false` (e.g. Qwen2.5, non-reasoning
  models) silently keeps its default — exactly as Ollama does — rather than erroring or forcing a block.
- Standards: OWASP LLM01 (prompt-injection surface), CWE-74, CWE-668; NIST SSDF PW.5.

## How to use it
```bash
# Reasoning off — the answer has no <think> block:
curl -s localhost:11436/api/chat -H 'Content-Type: application/json' -d '{
  "model": "qwen3.5:0.8b",
  "messages": [{"role":"user","content":"Is 17 prime? Answer yes or no."}],
  "stream": false,
  "think": false
}'

# Reasoning on (default) — omit the field, or send "think": true.
```
`nexus-runtime serve` listens on port 11436 unless `--port` says otherwise (11434 is Ollama's own port). Without the
`Content-Type` header the runtime refuses the request with HTTP 415.

`think` works with and without `tools`, and on both streamed and non-streamed `/api/chat` requests.

## Dependencies
None added. Uses the existing `minijinja` sandbox (template probing) and standard-library thread-locals. CVE status:
no new third-party dependency introduced (checked 2026-12-21).

## Limitations & known risks
- Honoured on the Ollama `/api/chat` endpoint only. The OpenAI `/v1/chat/completions` endpoint uses its own
  reasoning controls and is unchanged here.
- Applies to the **text** ChatML path. Image/audio ChatML chats do not yet append a no-thinking prefix (they add no
  generation extra at all today); a reasoning model used with images will still reason — a documented follow-up.
- Effort levels (`"low"/"medium"/"high"`) are all treated as "on"; they are not yet differentiated.
- Reasoning is only suppressed for templates that implement `enable_thinking=false`. For other reasoning models the
  field is a silent no-op (matching Ollama).

## Troubleshooting
- **A `<think>` block still appears with `think: false`.** Confirm the model's chat template reacts to
  `enable_thinking=false` (Qwen3/3.5 do). Check `chatml_probe` learned a `generation_extra_no_thinking` for it;
  a model that writes nothing there cannot be suppressed from the prompt.
- **`think: "high"` still shows reasoning.** Expected — any non-`false` value means reasoning on.

## Test evidence
`cargo test -p nexus-runtime --lib chatml` (6/6, incl. `chatml_think_guard_disables_reasoning_for_reacting_templates`)
and `--lib ollama_tool_call` (5/5) pass; `rustfmt --edition 2021 --check` clean; `cargo clippy -p nexus-runtime --lib
-- -D warnings` exit 0 (2026-12-21).
