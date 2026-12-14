# Item 12: coding-agent clients and apps against NEXUS (`NTI-28`, `NTI-30`)

Plan row `NTI-28` ([plan](../../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md)): which coding-agent command lines work
against the native runtime (`nexus-runtime serve`) and through the 9router port ([`router9`](../../features/router9.md)),
what breaks, and what was fixed. Cloud half of the "PC + cloud matrix"; the PC half is check `NTI-PC-2` below.

## 1. Set-up

| Part | Version / value |
|---|---|
| Model | Qwen2.5-Coder-1.5B-Instruct Q4_K_M on the native runtime (the 4-core, 15 GB cloud box could not hold a 7B: the runtime was killed for memory) |
| Runtime | `nexus-runtime serve` on loopback, `/v1/messages` and `/v1/responses` dialects turned on |
| Router | `nexus-router9` (release build) on loopback, one provider `nexus-runtime` (Ollama wire), alias `*` → combo |
| Clients | Claude Code 2.1.346, Codex 0.177.3, Gemini CLI 0.73.0, Qwen Code 0.29.10, Aider 0.86.2 |
| Harness | [`scripts/research/nti28_client_matrix.py`](../../../scripts/research/nti28_client_matrix.py): one temporary HOME and work folder per cell, loopback base URLs only, no real keys |
| Protocol upstream | [`scripts/research/nti28_toolbot.py`](../../../scripts/research/nti28_toolbot.py): a scripted OpenAI upstream that answers with exactly one well-formed write/shell tool call, so a "task" fail can be told apart from a small model's mistakes |

Cells: **chat** = the client is asked to reply with the word `ready` (pass = exit 0 and the word in its output);
**task** = "create hello.py containing print('hello from nexus')" (pass = the file exists with that text).

## 2. Results (last attempt per cell)

| Client | Runtime direct, chat | router9, chat | router9, task (real 1.5B) | router9, task (protocol upstream) |
|---|---|---|---|---|
| Claude Code | fail: the runtime's `/v1/messages` dialect does not stream | **pass** (159 s, prefill of a ~12k-token prompt on 4 cores) | fail: model echoed text, no tool call | **pass** |
| Codex | fail: runtime refuses the `developer` role | **pass** after the new `/v1/responses` route (134 s); 404 before | fail: model declined | **pass** |
| Qwen Code | fail: asks `max_tokens` 32,768, runtime cap is 4,096 (400) | **pass** (174 s) | fail: model wrote a relative path, client refused it | **pass** |
| Aider | pass (22 s) | **pass** (18 s) | **pass** (6 s; runtime direct also passes, 5 s) | not needed (Aider edits files itself) |
| Gemini CLI | n/a: speaks only the Gemini API | real-model chat cell: see section 9 | not run (1.5B, see section 9) | **pass** after `NTI-99` (section 9); n/a before |

Reading the table: through router9 **four of five clients carry chat and tool calls end to end**; the real-model
task fails are the 1.5B model, not the wire (the protocol column passes for the same clients). Direct to the
runtime only Aider works.

## 3. What was fixed in this pass

1. **`/v1/responses` in router9** (`crates/nexus-router9/src/responses.rs`, streaming): Responses items →
   internal chat (instructions + `developer` → one system message, `function_call`/`custom_tool_call` → assistant
   tool calls, `function_call_output` → tool results, reasoning items dropped, non-function tools dropped and
   noted in the status ring), and the internal stream → Responses SSE events (`response.created` …
   `response.completed`, `function_call_arguments.delta/done`). Caps: 4,096 items, 256 tools, 4 MiB per item.
2. **`max_output_tokens` per provider** (`config.rs`, `upstream.rs`): router9 trims a client's `max_tokens` /
   `max_completion_tokens` / Ollama `num_predict` down to the provider's cap (never raises it). The shipped registry
   sets 4,096 for both `nexus-runtime` entries, matching the runtime's safety cap, which stays as it is on purpose.

## 4. Not fixed here (new rows)

- `NTI-99`: Gemini-API surface (`/v1beta/models/*:streamGenerateContent`) in router9 so Gemini CLI can use NEXUS.
- `NTI-100`: runtime dialect gaps seen directly: streaming `/v1/messages`, the `developer` role, and an opt-in
  "clamp instead of refuse" for `max_tokens` above the cap. Handed to the runtime / LM Studio API owners; router9
  already covers all three for clients that go through it.

## 5. PC check

`NTI-PC-2`: rerun the matrix on the owner's PC (A: drive) with a 7B+ coder model through router9 and the native
runtime, all five clients, chat + real-model task cells. Commands are in the run's `RUN.md` reproduce section.

## 6. Test evidence

- [`HistoryTest/runs/2026-12-12_223030Z_client-matrix-nti28_5c19dcb`](../../../HistoryTest/runs/2026-12-12_223030Z_client-matrix-nti28_5c19dcb/RUN.md)
  (verdict partial: real-model task cells fail on the 1.5B model; Gemini CLI untested). Every attempt is kept in
  `results/matrix-all-attempts.jsonl`, the final table in `results/matrix-final.jsonl`, client output in `logs/`.
- `responses.rs` unit tests (3) and the router9 suite pass after the change.

## 7. Security notes

The harness gives each client an empty temporary HOME (no real credentials), passes only loopback base URLs and a
dummy key, and runs clients in their non-interactive "auto-approve" modes **only inside a throw-away work folder**;
the protocol upstream binds to loopback and caps request bodies at 8 MiB. Client logs are stored with the work and
home paths replaced by placeholders.

## 8. Chat, research and automation apps (`NTI-30`)

Three apps from the owner's list, one per kind, against `nexus-runtime serve` as their OpenAI endpoint (same
1.5B model, loopback only, dummy key):

| App | Kind | How it was driven | Result |
|---|---|---|---|
| n8n 2.50.9 | automation | Basic LLM Chain + OpenAI Chat Model node, credential base URL = runtime `/v1`, `n8n execute` | **pass** with no change |
| GPT Researcher 0.17.0 | research | `report_source=local` over one fixture document | **fail → pass**: report was cut at 32 tokens (164 chars) because the runtime ignored `max_completion_tokens`; after the fix 1,573 chars with the right answer (33 days). Through router9 it already passed |
| NextChat (MIT, built at `1d3dc331`) | chat | its web UI in headless Chromium (Playwright) | **fail → pass**: the runtime refused `presence_penalty`/`frequency_penalty`, which NextChat always sends at 0; after the fix the UI answers |
| Flowise 3.1.4 | workflow builder | — | not run: its npm install fails on a native module build here (tried first) |

Fixes (commit `1eeb4ea3`, `crates/nexus-runtime`): the chat route reads `max_completion_tokens` (it wins over
`max_tokens`, as in OpenAI's API; the same 4,096 safety cap applies), and the two penalties move to the
conditional list in `registry/unx-generation-params.json`: accepted at exactly 0 (OpenAI's default, which changes
nothing), still refused at any other value because ignoring it would silently change the output.

Still open for `NTI-100`: a request with no output limit at all gets the runtime's 32-token default
(`default_max_tokens`, settable at runtime); OpenAI's default is "up to the context". GPT Researcher's planning
calls hit it (their answers were short but usable).

Evidence: [`HistoryTest/runs/2026-12-12_234652Z_apps-nti30_1eeb4ea`](../../../HistoryTest/runs/2026-12-12_234652Z_apps-nti30_1eeb4ea/RUN.md)
(scripts, workflow, before/after reports, captured requests and the NextChat server log are in `results/`).

## 9. Gemini CLI through router9 (`NTI-99`, 2026-12-13)

`NTI-99` added a Gemini API surface to router9 (`crates/nexus-router9/src/gemini.rs`, route `/v1beta/models/*`), so
Gemini CLI can use NEXUS. Wire facts came from a loopback capture of Gemini CLI 0.73.0 (which bundles
`@google/genai` 1.30.0) against a local capture server, with usage statistics, telemetry and auto-update off:

- Chat uses only `POST /v1beta/models/{model}:streamGenerateContent?alt=sse`; the key is sent in the
  `x-goog-api-key` header (router9 accepts it there; a `?key=` URL parameter is never accepted).
- Tools arrive as `functionDeclarations` with `parametersJsonSchema`; the CLI gives each `functionCall` its own id and
  returns results as `functionResponse {id, name, response: {output}}`; model turns may carry `thoughtSignature`.
- The SDK's SSE reader stalls on SSE comment lines, so this route sends no heartbeat comments (the OpenAI and
  Anthropic routes still do). A failure after the stream starts is one bare `{"error": {...}}` chunk, which the SDK
  turns into an error the CLI shows.
- Headless runs need `GEMINI_CLI_TRUST_WORKSPACE=true` (the client matrix now sets it and writes the CLI's settings
  with telemetry off).

Results, protocol upstream (the scripted tool bot from section 1, same as the other clients' protocol column):

| Model asked by the CLI | Result |
|---|---|
| `bot/script` (router9 provider/model name) | **pass**: the CLI called `write_file`, `hello.py` was written (1.3 s) |
| `gemini-2.5-flash` (the CLI's own default name, mapped by a router9 alias to `bot/script`) | **pass** (1.2 s) |

Not carried over from the Gemini API: hosted tools (Google Search, code execution), non-text parts (images, files)
and safety settings are dropped and named in router9's status line; `cachedContents`, `embedContent` and the model
list are not served (404). Details: [router9 feature page](../../features/router9.md).

Evidence: [`HistoryTest/runs/2026-12-13_023225Z_router9-gemini_277c4ab`](../../../HistoryTest/runs/2026-12-13_023225Z_router9-gemini_277c4ab/RUN.md)
(55 router9 tests pass: 47 unit incl. 10 Gemini translation tests, 3 `NTI-21`, 5 Gemini HTTP tests),
[`HistoryTest/runs/2026-12-13_023242Z_client-matrix-nti99_277c4ab`](../../../HistoryTest/runs/2026-12-13_023242Z_client-matrix-nti99_277c4ab/RUN.md)
(2 of 2 protocol task cells pass).

Results, real model (2026-12-13): router9 provider `rt` = `nexus-runtime` serving Qwen2.5-Coder-1.5B-Instruct Q8_0 on
the same machine (CPU, 4 vCPU), chat cell "Reply with the single word: ready":

| Model asked by the CLI | Result |
|---|---|
| `rt/qwen2.5-coder-1.5b-instruct-q8_0` (the local model by name) | attempt 1: **timeout** at 480 s (cold); attempt 2: **pass**, the CLI printed `ready` after 266 s (part of the prompt may have been in the runtime's prefix cache from timing probes) |
| `gemini-2.5-flash` (alias to the local model) | **refused**: the runtime's locked child-safety check refuses the CLI's own system prompt (HTTP 400, router9 answers 503) |

Two findings:

- **Prompt size.** For a non-Gemini model name, Gemini CLI 0.73.0 sends a 30,328-character system prompt and 15
  tool declarations, about 49 KB or roughly 12k tokens per request. A 1.5B model on a 4 vCPU CPU box needs minutes for
  the first request. Use a GPU, a faster machine, or keep the session open so the prefix is reused.
- **Child-safety false positive.** For Gemini model names, the CLI's prompt contains the words "explicit" (on the
  sexual-term list) and "kind" (on the detector's German minor-word list, German *Kind* = child). The detector joins
  the two anywhere in a text, so every such request is refused before a model runs. Found by sending the captured
  prompt to the runtime paragraph by paragraph, then removing words while the refusal held: the smallest refused text
  is "explicit kind". The rule is locked (owner decision D10) and was not changed; the finding went to the owner. Until
  then, name the local model directly (`-m provider/model`) instead of mapping a Gemini name to it.

Evidence: [`HistoryTest/runs/2026-12-13_034541Z_client-matrix-nti99_9a2f6a5`](../../../HistoryTest/runs/2026-12-13_034541Z_client-matrix-nti99_9a2f6a5/RUN.md)
(attempt 1, 0 of 2, with the analysis note),
[`HistoryTest/runs/2026-12-13_040459Z_client-matrix-nti99_9a2f6a5`](../../../HistoryTest/runs/2026-12-13_040459Z_client-matrix-nti99_9a2f6a5/RUN.md)
(attempt 2, pass).
