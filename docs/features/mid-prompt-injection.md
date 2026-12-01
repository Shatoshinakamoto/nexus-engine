# Mid-prompt injection on every runtime

Plan and per-runtime matrix: [`docs/roadmap/MID-PROMPT-INJECTION-PLAN.md`](../roadmap/MID-PROMPT-INJECTION-PLAN.md)
(ids `MPI-<n>`). Built on the Rubik's Cube runtime's Safe Mutation Windows (`RCR-4`,
[`rubiks-cube-runtime.md`](rubiks-cube-runtime.md)).

## 1. Overview

While a model is still writing its answer, you can add a message to it. The model reads the new message at its next
step and continues with it in mind; nothing already written is thrown away. Example: you ask a model to count to 40,
it starts "1, 2, 3, 4, 5," and you add "Stop counting now. Reply with only the word DONE." The model answers "DONE".

This page covers what was added on top of RCR-4 (2026-12-01):

| Task | What you get |
|---|---|
| `MPI-1` | User-turn injection for every chat template with a structured renderer: ChatML (Qwen), Llama 3, Gemma 2/3, Gemma 4, Granite 3/4, GLM-4, Phi 3/4, Harmony (gpt-oss), Codestral/Mistral, Llama 3.2 reference, Qwen3-Coder. |
| `MPI-5` | `"nexus_inject": true` on the runtime's Ollama-shaped `/api/chat` and `/api/generate` streams (before: only `/v1/chat/completions`). |
| `MPI-3` (part) | Injection into chats that carry pictures (the pictures are prefilled first). |
| `MPI-11` | The middleware proxy (`nexus-proxy`) takes injections for any model: natively for models the NEXUS runtime serves, by labelled cancel-and-resume for Ollama. |
| `MPI-12` | The desktop chat shows **Add to answer** while a reply streams. |
| `MPI-4` | `"nexus_inject": true` on streamed `/v1/chat/completions` requests with tools. |
| `MPI-2`, `MPI-6` | Tested on every native family (dense, MoE, DeepSeek MLA, Mamba, hybrid, direct GGUF / safetensors loads), also with the Neuro-Synaptic gate on. |

## 2. How it works

```mermaid
sequenceDiagram
    participant UI as Desktop chat
    participant Shell as claude-rust shell
    participant Proxy as nexus-proxy
    participant RT as NEXUS runtime
    participant OL as Ollama
    UI->>Shell: chat.start {inject: true}
    Shell->>Proxy: POST /api/chat {stream, nexus_inject}
    alt model served by the runtime (native)
        Proxy->>RT: POST /api/chat {nexus_inject}
        RT-->>Proxy: first line: nexus_session (runtime id, kept in the proxy)
    else other upstream (restart)
        Proxy->>OL: POST /api/chat
    end
    Proxy-->>Shell: first line: nexus_session (proxy id, kept in the shell), nexus_inject_mode
    Shell-->>UI: inject-ready {mode}
    UI->>Shell: chat.inject {streamId, content}
    Shell->>Proxy: POST /api/nexus/sessions/{proxy id}/inject
    alt native
        Proxy->>RT: POST /v1/nexus/sessions/{runtime id}/inject
        Note over RT: delta prefill at the next step boundary (RCR-4)
    else restart
        Note over Proxy,OL: proxy drops the Ollama stream, appends the partial answer and the user turn, re-opens it
    end
```

**Markers (`MPI-1`).** `RuntimeTokenizer::chat_turn_injection` builds ChatML and Llama 3 markers directly. For every
other structured template it renders `[user "x", assistant "1", user CONTENT]` and `[user "x", assistant "2", user
CONTENT]` with the model's own renderer and takes the tokens the two share at the end: that is exactly what the
template puts after an assistant reply (closing the turn, the user turn, opening the next assistant turn, plus any
template rule such as GLM's `/nothink` or Gemma 4's empty thought channel). If the two renderings do not differ in
exactly one place, the function returns `None` and the caller must inject raw text.

**Runtime routes (`MPI-5`).** `server.rs` `open_injection` registers the stream in the RCR-4 `InjectRegistry`; the
first NDJSON line carries `nexus_session` and `nexus_inject_url`; the last line carries `nexus_injections_applied`
(emitted-token counts). `mid_prompt.rs` adds `NexusEngine::generate_injectable` (raw prompt) and
`generate_chat_images_injectable` (pictures), which drain the injector between steps like `generate_chat_injectable`.

**Proxy (`MPI-11`).** `crates/nexus-proxy/src/routes/inject.rs`. `native`: forwards the flag, hides the runtime id,
relays `POST /api/nexus/sessions/{id}/inject` (alias `/v1/...`). `restart`: on an injection it drops the upstream
response (Ollama stops generating when the connection closes), appends `{"role":"assistant", partial}` and
`{"role":"user", content}`, sends a `nexus_injected` line and opens a new upstream stream into the same client
response. The final line carries `nexus_inject_mode: "restart"` and `nexus_injections_applied` (content-chunk counts).

**Desktop (`MPI-12`).** `claude-rust/core/src/chat.rs`: `chat.start` accepts `inject: true`; the shell stores the
proxy id per stream and emits `inject-ready` / `injected`; `chat.inject {streamId, content}` posts the user turn.
`claude-ui`: `lib/chat.ts` `injectMessage` closes the current reply, records your message as a user turn and streams
the rest into a new assistant turn; `views/Chat.tsx` shows the mode badge and **Add to answer**.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Injected text forging control tokens (prompt injection into the template) | Content is always encoded as text; markers come only from the vocabulary or the renderer. Tests type `<|im_end|>`, `<end_of_turn>`, `<|end|>` etc. into content and check no control token appears. | CWE-74, OWASP LLM01 |
| Another client injecting into my stream | 128-bit CSPRNG ids, allow-listed format, same 404 for unknown/ended ids, removed when the stream ends; the proxy issues its own ids and never shows the runtime's; the shell never shows the proxy's to the window. | CWE-330, CWE-639, CWE-204, CWE-613 |
| Resource exhaustion | 32 KiB content cap at every layer, 4096-token mailbox, 256 open streams per runtime and proxy, 4 queued injections per proxy stream, 8 restarts per stream, 1 MiB per upstream line, 1 MiB partial answer. | CWE-400, NIST SC-5 |
| SSRF through injection | The client never names a URL; the proxy sends only to the upstream that served the stream (startup-validated) and honours the offline switch. | CWE-918, NIST SC-7 |
| Unmoderated injected text | The runtime passes injected text through the same content gate as prompts. | W5-F6 |
| Misleading "live" claims | `restart` mode is labelled in the header, the first line, every marker line and the desktop badge. | MPI-D2 |

Limits: the proxy itself has no content gate; injections relayed to Ollama are not moderated by NEXUS (same as
ordinary prompts sent to Ollama through the proxy).

## 4. How to use it

Runtime, Ollama shape:

```bash
curl -N http://127.0.0.1:11436/api/chat -d '{"model":"qwen","stream":true,"nexus_inject":true,
  "messages":[{"role":"user","content":"Count from 1 to 40."}]}'
# first line: {"nexus_session":"<32 hex>","nexus_inject_url":"/v1/nexus/sessions/<id>/inject",...}
curl http://127.0.0.1:11436/v1/nexus/sessions/<id>/inject -d '{"content":"Stop counting. Say DONE."}'
```

Through the proxy (any model):

```bash
curl -N http://127.0.0.1:11435/api/chat -d '{"model":"llama3.2","stream":true,"nexus_inject":true,"messages":[...]}'
curl http://127.0.0.1:11435/api/nexus/sessions/<proxy id>/inject -d '{"content":"Stop. Say DONE."}'
# -> 202 {"mode":"restart","queued":true}   (or {"mode":"native","queued_tokens":n} for runtime models)
```

`"as": "text"` adds raw text inside the current answer; it works only in `native` mode.

Desktop: send a message, and while the reply is still streaming type another message and press **Add to answer**
(or Enter). The badge says **Adds live** (native) or **Adds by restarting the reply** (restart).

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `getrandom` (added to `nexus-proxy`) | 0.2 (same as `nexus-runtime`, already in `Cargo.lock`) | OS CSPRNG for proxy session ids | No new crate version in the lock file; `cargo audit` not run in this change (see Security Notes in the PR). |

No other new dependency.

## 6. Limitations and known risks

- Templates rendered only by the free-text fallback (`format_chat`) have no user-turn injection; inject raw text.
- Injecting a **picture** mid-answer (`GenSession::inject_image`, `MPI-3` rest) is not built yet; text can be injected
  into picture chats.
- Tool-enabled streams (`MPI-4`) take injections, but the tool turn is buffered: the client gets the session id first and the reply (or the tool calls) at the end. Injected text is read while the model writes, and the tool calls are parsed from the whole turn.
- Restart mode re-sends the conversation; cost depends on the upstream's prompt cache. Ollama's final `eval_count`
  covers only the last segment.
- In the desktop, tokens already in flight when you press **Add to answer** may appear in the new reply turn.
- The Neuro-Synaptic gate does not act on Mamba blocks, so gated injection on a pure Mamba model is the ungated result. Since NNS-2 the gate also acts inside MoE experts, and injection with it (and with the NNS-3 adaptive expert count) still equals a longer prompt.
- Real-model checks for DeepSeek-V2-Lite and a pure Mamba model are still open (`MPI-2`).
- Generators (diffusion, MusicGen, TTS) are planned (`MPI-7..9`) and wait for the cortex thread's sampler hooks.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `400 nexus_inject needs "stream": true` | Injection needs a streamed request. |
| `400 ... and a live upstream` (proxy) | The proxy runs with the mock upstream; turn it off. |
| `400 unsupported_in_restart_mode` | `"as": "text"` sent to an Ollama-served model; use a user turn. |
| `409 not_ready` (proxy, native) | The runtime has not opened its side yet; retry after the first token. |
| `404 session_not_found` | The stream already ended, or the id is wrong. |
| `this model's chat format has no user-turn injection` | Free-text template; use `"as": "text"`. |
| Desktop shows no **Add to answer** | Demo replies, or the proxy/upstream did not open the stream for injection. |

## 8. Test evidence

- Real models: [`2026-12-01_022523Z_runtime-mpi_8ac6673`](../../HistoryTest/runs/2026-12-01_022523Z_runtime-mpi_8ac6673/RUN.md): Granite 4.0 H 350M, Gemma 3 270M, Qwen 2.5 0.5B Q8_0 and Q4_K_M all answer "DONE" (pass).
- Runtime full suite, every target: [`2026-12-01_022344Z_runtime_8ac6673`](../../HistoryTest/runs/2026-12-01_022344Z_runtime_8ac6673/RUN.md) (949 passed, 0 failed). An earlier run [`2026-12-01_021840Z_runtime_8ac6673`](../../HistoryTest/runs/2026-12-01_021840Z_runtime_8ac6673/RUN.md) had 1 failure in the sandboxed Python converter test (unrelated to MPI, passes alone: [`2026-12-01_022334Z_runtime_8ac6673`](../../HistoryTest/runs/2026-12-01_022334Z_runtime_8ac6673/RUN.md)) and stopped before the integration tests.
- Proxy: [`2026-12-01_022516Z_proxy_8ac6673`](../../HistoryTest/runs/2026-12-01_022516Z_proxy_8ac6673/RUN.md) (66 passed).
- Desktop shell: [`2026-12-01_022004Z_claude-rust_8ac6673`](../../HistoryTest/runs/2026-12-01_022004Z_claude-rust_8ac6673/RUN.md) (184 passed); UI: [`2026-12-01_022010Z_claude-ui_8ac6673`](../../HistoryTest/runs/2026-12-01_022010Z_claude-ui_8ac6673/RUN.md) (205 passed, 1 skipped; typecheck clean).
- Families and gate (`MPI-2`, `MPI-6`): [`2026-12-01_023030Z_runtime-mpi-families_e8cca59`](../../HistoryTest/runs/2026-12-01_023030Z_runtime-mpi-families_e8cca59/RUN.md) (30 comparisons equal, pass).
- Real models with the gate off and on (`MPI-2`, `MPI-6`): [gate off](../../HistoryTest/runs/2026-12-01_023321Z_runtime-mpi-real-gate_505e0da/RUN.md), [`sffn=0.6`](../../HistoryTest/runs/2026-12-01_023342Z_runtime-mpi-real-gate_505e0da/RUN.md): Qwen 2.5 0.5B, Granite 4.0 H 350M, Gemma 3 270M answer DONE and equal the longer prompt (pass). Set `NEXUS_REAL_INJECT_GATE` to a gate setting to repeat it.
- After NNS-2 / NNS-3 (gate in MoE experts, adaptive expert count): [`2026-12-01_093636Z_runtime-mpi-families_d168672`](../../HistoryTest/runs/2026-12-01_093636Z_runtime-mpi-families_d168672/RUN.md) (40 comparisons equal, pass).
- Tools (`MPI-4`): [`2026-12-01_093858Z_runtime-mpi-tools_6e833a9`](../../HistoryTest/runs/2026-12-01_093858Z_runtime-mpi-tools_6e833a9/RUN.md) (5 passed).
