# Mid-prompt injection on every runtime

Plan and per-runtime matrix: [`docs/roadmap/MID-PROMPT-INJECTION-PLAN.md`](../roadmap/MID-PROMPT-INJECTION-PLAN.md)
(ids `MPI-<n>`). Follow-ups after the answer, context updates and longer runs:
[mid-prompt extensions](mid-prompt-extensions.md) (`MPX`). Built on the Rubik's Cube runtime's Safe Mutation Windows (`RCR-4`,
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
| `MPI-3` | Injection into chats that carry pictures, and a new picture added mid-answer, in the engine (`GenSession::inject_image`) and over HTTP (`images` on the inject route, through the proxy too). |
| `MPI-11` | The middleware proxy (`nexus-proxy`) takes injections for any model: natively for models the NEXUS runtime serves, by labelled cancel-and-resume for Ollama. |
| `MPI-12` | The desktop chat shows **Add to answer** while a reply streams. |
| `MPI-7..9` | Edits to running media generators: switch a music prompt, add a sentence or change the voice of streamed speech, switch a picture prompt between sampler steps (engine). |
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
In native mode the runtime lists applied injections only on its last line (`nexus_injections_applied`), so the shell
announces each one not yet announced there (at most 64 per stream); restart mode announces them with its
`nexus_injected` lines, and each injection is announced once.
`claude-ui`: `lib/chat.ts` `injectMessage` closes the current reply, records your message as a user turn and streams
the rest into a new assistant turn; `views/Chat.tsx` shows the mode badge and **Add to answer**.

**Undo of an added message (RCR-6 follow-up, desktop + proxy).** The runtime's undo (`POST
/v1/nexus/sessions/{id}/undo`, checkpoints and `nexus_rollback` lines; see `rubiks-cube-runtime.md`) is relayed by the
proxy at `POST /api/nexus/sessions/{id}/undo` (alias `/v1/...`) with the proxy's own id, for native streams only;
the proxy's first line carries `nexus_undo_url` for them, and the runtime's own undo URL is removed from relayed
lines. The app core adds `chat.undo` (stream id only) and turns a `nexus_rollback` line into a `rollback` event
(`keepChars`, capped at 1,000,000). `lib/chat.ts` keeps the parts of a streamed reply (one per added message, with
the character offset where each began): **Undo added message** removes the added user turn and continues the reply
in the turn before it, and a `rollback` cuts the reply to `keepChars` Unicode code points (parts after that point
are removed with their user turns). The message's text goes back into an empty composer.

**Media edits (`MPI-7..9`).** `media_inject.rs` holds one bounded mailbox per running media stream and the route
`POST /v1/nexus/media/{id}/inject` with a body `{"kind": ..., "content": ...}`. A streamed music or speech request with
`"nexus_inject": true` gets `nexus_session`, `nexus_inject_url` and `nexus_inject_kinds` on its start line, and the
done line lists `nexus_edits_applied`.

| Generator | Edit kinds | What happens | Mode |
|---|---|---|---|
| MusicGen (`/v1/nexus/audio/generate/stream`) | `prompt` | The T5 conditioning is recomputed and used from the next decoder step (`MusicGen::generate_streaming_with_edits`). Frames already generated, the attention cache and the random sequence are kept, so everything sent before the switch is unchanged. Recorded in 20 ms frames. | adapted (conditioning switch) |
| VITS (`/v1/nexus/speech/generate/stream`, OGEC-6c default) | `append` (`describe` accepted, no effect: one fixed voice) | Between texts: `append` is spoken next in the same stream, one clip clock, only the very last chunk marked `last`. Recorded in samples. | adapted (between sentences) |
| Parler-TTS (`/v1/nexus/speech/generate/stream`) | `append`, `describe` | Between sentences: `describe` changes the voice description, `append` is spoken next in the same stream. Chunks keep one clip clock; only the very last chunk is marked `last`. Recorded in samples. | adapted (between sentences) |
| SD-Turbo (engine only) | prompt switch | `SdTurbo::generate_with_prompt_edits`: the text embedding is replaced from step `i` on; latents and noise are kept. A switch before step 0 equals generating with the new prompt. No streamed picture route exists yet, so there is no HTTP edit for pictures. | adapted |

**Pictures mid-answer (`MPI-3`).** `GenSession::inject_image(content, picture)` derives the user turn with the
template's own image markers (rendering `[user "x", assistant "1"/"2", user picture+content]` and keeping the shared
tail), encodes the picture with the model's vision encoder and queues the ids with the picture span
(`inject_tokens_with_images`). At the next step the text runs through the model as usual and the picture's soft
tokens go through as one block with bidirectional attention, exactly as in prefill, so the result equals a prompt that
already held the picture. A session that took a picture never feeds the prefix cache.

Over HTTP, `POST /v1/nexus/sessions/{id}/inject` takes `"images": ["<base64 PNG or JPEG>"]` (one picture) with a
user turn. The route decodes the picture with the chat-picture limits, builds the turn with
`NexusEngine::image_turn_injection` (the vision encoder runs off the async workers) and queues the ids and the
picture span as one mailbox entry (`Injector::inject_with_images`), so the serial paths and the batching scheduler
(including its replay after a preemption) apply it whole. The proxy forwards `images` to the runtime in native
mode and, in restart mode, puts them on the re-prompted Ollama user turn (Ollama's own `images` field).

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Injected text forging control tokens (prompt injection into the template) | Content is always encoded as text; markers come only from the vocabulary or the renderer. Tests type `<|im_end|>`, `<end_of_turn>`, `<|end|>` etc. into content and check no control token appears. | CWE-74, OWASP LLM01 |
| Another client injecting into my stream | 128-bit CSPRNG ids, allow-listed format, same 404 for unknown/ended ids, removed when the stream ends; the proxy issues its own ids and never shows the runtime's; the shell never shows the proxy's to the window. | CWE-330, CWE-639, CWE-204, CWE-613 |
| Resource exhaustion | Injectable proxy streams: 4 h total and 300 s without a chunk (instead of the 30 s whole-request upstream timeout, which cut long replies); 32 KiB content cap at every layer, 4096-token mailbox, 256 open streams per runtime and proxy, 4 queued injections per proxy stream, 8 restarts per stream, 1 MiB per upstream line, 1 MiB partial answer. | CWE-400, NIST SC-5 |
| SSRF through injection | The client never names a URL; the proxy sends only to the upstream that served the stream (startup-validated) and honours the offline switch. | CWE-918, NIST SC-7 |
| Unmoderated injected text | The runtime passes injected text through the same content gate as prompts. | W5-F6 |
| Ungated media edits | Every media edit passes the same media content gate (locked child-safety rule, fail closed) as the request's own text before it is queued; kinds are allow-listed per stream; 1000 characters (speech: 600 / 300), 4 queued, 8 per stream, 64 open streams. | OGEC-SR-1, UNX-SEC-15, CWE-20, CWE-400 |
| Misleading "live" claims | `restart` mode is labelled in the header, the first line, every marker line and the desktop badge. | MPI-D2 |

Limits: the proxy itself has no content gate; injections relayed to Ollama are not moderated by NEXUS (same as
ordinary prompts sent to Ollama through the proxy).

## 4. How to use it

Runtime, Ollama shape:

```bash
J='Content-Type: application/json'   # runtime and proxy answer 415 to a JSON body sent without this header
curl -N http://127.0.0.1:11436/api/chat -H "$J" -d '{"model":"qwen","stream":true,"nexus_inject":true,
  "messages":[{"role":"user","content":"Count from 1 to 40."}]}'
# first line: {"nexus_session":"<32 hex>","nexus_inject_url":"/v1/nexus/sessions/<id>/inject",...}
curl http://127.0.0.1:11436/v1/nexus/sessions/<id>/inject -H "$J" -d '{"content":"Stop counting. Say DONE."}'
```

Through the proxy (any model; `$J` is the header set above):

```bash
curl -N http://127.0.0.1:11435/api/chat -H "$J" \
  -d '{"model":"llama3.2","stream":true,"nexus_inject":true,"messages":[...]}'
curl http://127.0.0.1:11435/api/nexus/sessions/<proxy id>/inject -H "$J" -d '{"content":"Stop. Say DONE."}'
# -> 202 {"mode":"restart","queued":true}   (or {"mode":"native","queued_tokens":n} for runtime models)
```

`"as": "text"` adds raw text inside the current answer; it works only in `native` mode.

Desktop: send a message, and while the reply is still streaming type another message and press **Add to answer**
(or Enter). The badge says **Adds live** (native) or **Adds by restarting the reply** (restart).
After adding a message to a native reply, **Undo added message** takes it back: the model returns to where it was
before reading it and continues; the text comes back to the message box. Restart-mode replies (Ollama) cannot undo.

Cloud click-through (test only, no Tauri window): start `nexus-runtime serve` (11436) and `nexus-proxy --runtime-url
http://127.0.0.1:11436` (11435), then

```bash
cd claude-rust && cargo run --example headless_bridge -- "$(mktemp -d)" 11500   # INSECURE — DEV ONLY: throwaway folder
cd claude-ui && npm run build && node tests/mpi-desktop-click.mjs --bridge 11500 --model <model name> --out <dir>
```

Music or speech, with edits:

```bash
J='Content-Type: application/json'
curl -N http://127.0.0.1:11436/v1/nexus/speech/generate/stream -H "$J" \
  -d '{"input":"Hello there.","nexus_inject":true}'
# start line: {"type":"start",...,"nexus_session":"<32 hex>","nexus_inject_url":"/v1/nexus/media/<id>/inject",
#              "nexus_inject_kinds":["append","describe"]}
curl http://127.0.0.1:11436/v1/nexus/media/<id>/inject -H "$J" -d '{"kind":"append","content":"One more sentence."}'
# -> 202 {"queued":true,"kind":"append"}
curl -N http://127.0.0.1:11436/v1/nexus/audio/generate/stream -H "$J" \
  -d '{"task":"text-to-audio","prompt":"calm piano","duration_secs":10,"nexus_inject":true}'
curl http://127.0.0.1:11436/v1/nexus/media/<id>/inject -H "$J" -d '{"kind":"prompt","content":"upbeat drums"}'
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `getrandom` (added to `nexus-proxy`) | 0.2 (same as `nexus-runtime`, already in `Cargo.lock`) | OS CSPRNG for proxy session ids | No new crate version in the lock file; `cargo audit` not run in this change (see Security Notes in the PR). |

No other new dependency.

## 6. Limitations and known risks

- Templates rendered only by the free-text fallback (`format_chat`) have no user-turn injection; inject raw text.
- One picture per injected turn, vision models only (Gemma 3 with its projector today); the desktop's **Add to
  answer** sends text only.
- Tool-enabled streams (`MPI-4`) take injections, but the tool turn is buffered: the client gets the session id first and the reply (or the tool calls) at the end. Injected text is read while the model writes, and the tool calls are parsed from the whole turn.
- Restart mode re-sends the conversation; cost depends on the upstream's prompt cache. Ollama's final `eval_count`
  covers only the last segment.
- In the desktop, text the model wrote before it read your message can appear at the start of the new reply turn:
  the runtime's output safety gate (`media_stream_gate.rs`) holds back up to about 256 bytes until they are checked,
  so the turn split is at your click, not at the exact token (seen in the cloud click-through).
- The desktop click-through ran in the cloud against the real app core through a headless test harness
  (`claude-rust/core/examples/headless_bridge.rs`), not inside the Tauri window; a run in the real window on the
  owner's PC is still open.
- The Neuro-Synaptic gate does not act on Mamba blocks, so gated injection on a pure Mamba model is the ungated result. Since NNS-2 the gate also acts inside MoE experts, and injection with it (and with the NNS-3 adaptive expert count) still equals a longer prompt.
- Media edits are adapted, not native: a music prompt switch mixes conditionings for the frames in flight (the
  delay pattern spans 4 steps); a speech `append` waits for the current sentence to end; pictures have no streamed
  route, so picture edits exist only in the engine (`SdTurbo::generate_with_prompt_edits`).
- The stored clip of an edited music or speech stream is the whole stream; the provenance record names the request,
  not each edit.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `400 unsupported_kind` (media) | Music takes `prompt`; speech takes `append` and `describe`. |
| `403 content_blocked` (media) | The edit failed the media content gate, like a blocked prompt would. |
| `429 queue-full` / `edit-limit` (media) | At most 4 edits waiting and 8 per stream. |
| `400 nexus_inject needs /v1/nexus/audio/generate/stream` | Edits need the streamed music route. |
| `400 nexus_inject needs "stream": true` | Injection needs a streamed request. |
| `400 at most 1 image per injection` / `images need "as": "user_turn"` | Send one picture, on a user turn. |
| `400 this model has no vision encoder` (inject with `images`) | The running model is text-only. |
| `400 ... and a live upstream` (proxy) | The proxy runs with the mock upstream; turn it off. |
| `400 unsupported_in_restart_mode` | `"as": "text"` sent to an Ollama-served model; use a user turn. |
| `409 not_ready` (proxy, native) | The runtime did not open its side within 60 s (the proxy waits that long since 2026-12-01); check that the model loads. |
| `404 session_not_found` | The stream already ended, or the id is wrong. |
| `this model's chat format has no user-turn injection` | Free-text template; use `"as": "text"`. |
| `400 unsupported_in_restart_mode` on undo / no **Undo added message** | The reply is served by Ollama (restart mode); undo needs the native runtime's checkpoints. |
| Desktop shows no **Add to answer** | Demo replies, or the proxy/upstream did not open the stream for injection. |
| Desktop reply stops after about 30 s with "upstream stream failed" | Proxy before 2026-12-01: its whole-request upstream timeout (`NEXUS_UPSTREAM_TIMEOUT_SECS`, default 30 s) cut injectable streams. Fixed; injectable streams now run up to 4 h and end only after 300 s without a chunk. |
| Click-through harness: replies stop after about 32 tokens | The runtime's `default_max_tokens`; raise it with `POST /v1/nexus/runtime/config {"default_max_tokens":400}` so there is time to click. |

## 8. Test evidence

- Real models: [`2026-12-01_022523Z_runtime-mpi_8ac6673`](../../HistoryTest/runs/2026-12-01_022523Z_runtime-mpi_8ac6673/RUN.md): Granite 4.0 H 350M, Gemma 3 270M, Qwen 2.5 0.5B Q8_0 and Q4_K_M all answer "DONE" (pass).
- Runtime full suite, every target: [`2026-12-01_022344Z_runtime_8ac6673`](../../HistoryTest/runs/2026-12-01_022344Z_runtime_8ac6673/RUN.md) (949 passed, 0 failed). An earlier run [`2026-12-01_021840Z_runtime_8ac6673`](../../HistoryTest/runs/2026-12-01_021840Z_runtime_8ac6673/RUN.md) had 1 failure in the sandboxed Python converter test (unrelated to MPI, passes alone: [`2026-12-01_022334Z_runtime_8ac6673`](../../HistoryTest/runs/2026-12-01_022334Z_runtime_8ac6673/RUN.md)) and stopped before the integration tests.
- Proxy: [`2026-12-01_022516Z_proxy_8ac6673`](../../HistoryTest/runs/2026-12-01_022516Z_proxy_8ac6673/RUN.md) (66 passed).
- Desktop shell: [`2026-12-01_022004Z_claude-rust_8ac6673`](../../HistoryTest/runs/2026-12-01_022004Z_claude-rust_8ac6673/RUN.md) (184 passed); UI: [`2026-12-01_022010Z_claude-ui_8ac6673`](../../HistoryTest/runs/2026-12-01_022010Z_claude-ui_8ac6673/RUN.md) (205 passed, 1 skipped; typecheck clean).
- Families and gate (`MPI-2`, `MPI-6`): [`2026-12-01_023030Z_runtime-mpi-families_e8cca59`](../../HistoryTest/runs/2026-12-01_023030Z_runtime-mpi-families_e8cca59/RUN.md) (30 comparisons equal, pass).
- Real models with the gate off and on (`MPI-2`, `MPI-6`): [gate off](../../HistoryTest/runs/2026-12-01_023321Z_runtime-mpi-real-gate_505e0da/RUN.md), [`sffn=0.6`](../../HistoryTest/runs/2026-12-01_023342Z_runtime-mpi-real-gate_505e0da/RUN.md): Qwen 2.5 0.5B, Granite 4.0 H 350M, Gemma 3 270M answer DONE and equal the longer prompt (pass). Set `NEXUS_REAL_INJECT_GATE` to a gate setting to repeat it.
- After NNS-2 / NNS-3 (gate in MoE experts, adaptive expert count): [`2026-12-01_093636Z_runtime-mpi-families_d168672`](../../HistoryTest/runs/2026-12-01_093636Z_runtime-mpi-families_d168672/RUN.md) (40 comparisons equal, pass).
- Tools (`MPI-4`): [`2026-12-01_093858Z_runtime-mpi-tools_6e833a9`](../../HistoryTest/runs/2026-12-01_093858Z_runtime-mpi-tools_6e833a9/RUN.md) (5 passed).
- Desktop **Undo added message** (cloud, real app core + proxy + native runtime): [`2026-12-01_153643Z_claude-ui-mpi-undo_6b36d53`](../../HistoryTest/runs/2026-12-01_153643Z_claude-ui-mpi-undo_6b36d53/RUN.md): 18 of 18 checks; Add to answer gets BANANA, then a second added message is undone (a real rollback kept 52 characters), its turn goes, its text returns to the composer and the model does not follow it (pass).
- Desktop click-through (`MPI-12`), cloud: [`2026-12-01_103228Z_claude-ui-mpi-click_417301d`](../../HistoryTest/runs/2026-12-01_103228Z_claude-ui-mpi-click_417301d/RUN.md): the real UI, app core, proxy and native runtime with Qwen 2.5 0.5B; 12 of 12 checks, the model answers BANANA after **Add to answer** (pass). Shell after the announcement fix: [`2026-12-01_103101Z_claude-rust_417301d`](../../HistoryTest/runs/2026-12-01_103101Z_claude-rust_417301d/RUN.md) (172 passed).
- Desktop click-through (`MPI-12`), real window on Windows: [first run](../../HistoryTest/runs/2026-12-01_112040Z_desktop-mpi-window_4488bba/RUN.md) and [re-run](../../HistoryTest/runs/2026-12-01_144751Z_desktop-mpi-window_a1e7081/RUN.md) failed (2 of 3): the proxy's 30 s whole-request timeout cut the reply with "upstream stream failed". Fixed in the proxy. [Run 3](../../HistoryTest/runs/2026-12-01_150102Z_desktop-mpi-window_cf02f87/RUN.md) streamed 9 minutes without error but the click landed before the runtime's session line and got `409 not_ready`; the proxy now waits for it. [Run 4](../../HistoryTest/runs/2026-12-01_151651Z_desktop-mpi-window_ae05175/RUN.md) did not start (another desktop run held the window; invalid). **[Run 4b](../../HistoryTest/runs/2026-12-01_152447Z_desktop-mpi-window_ae05175/RUN.md): pass, 3 of 3** — the added message is its own turn and the native model answers BANANA in the real window.
- Media edits (`MPI-7..9`) on real SD-Turbo, MusicGen small and Parler-TTS tiny: [`2026-12-01_100319Z_runtime-mpi-media_2620250`](../../HistoryTest/runs/2026-12-01_100319Z_runtime-mpi-media_2620250/RUN.md) (4 passed; the run folder holds the three SD-Turbo pictures).
- Pictures over HTTP (`MPI-3`): [`2026-12-01_110749Z_runtime-mpi-image-http_062489a`](../../HistoryTest/runs/2026-12-01_110749Z_runtime-mpi-image-http_062489a/RUN.md) (synthetic mailbox equality and refusals; real Gemma 3 4B answers "Red" to a red picture posted to a running `/api/chat` stream; pass); proxy [`2026-12-01_110525Z_proxy-mpi-image_062489a`](../../HistoryTest/runs/2026-12-01_110525Z_proxy-mpi-image_062489a/RUN.md) (pass).
- Real DeepSeek-V2-Lite-Chat (`MPI-2`): first run failed ([`2026-12-01_105358Z_runtime-mpi-real-deepseek_4488bba`](../../HistoryTest/runs/2026-12-01_105358Z_runtime-mpi-real-deepseek_4488bba/RUN.md): DeepSeek-V2 chats were rendered by the free-text fallback, so no user turn could be injected); after the fix [`2026-12-01_110515Z_runtime-mpi-real-deepseek_062489a`](../../HistoryTest/runs/2026-12-01_110515Z_runtime-mpi-real-deepseek_062489a/RUN.md): the injected run equals the longer prompt and the model answers DONE (pass).
- Real pure Mamba (`MPI-2`): [`2026-12-01_105410Z_runtime-mpi-real-mamba_4488bba`](../../HistoryTest/runs/2026-12-01_105410Z_runtime-mpi-real-mamba_4488bba/RUN.md): mamba-130m (base model) with raw text injected continues token for token like the longer prompt (pass).
- Regression after the picture mailbox change: [`2026-12-01_111133Z_runtime-mpi-regress_062489a`](../../HistoryTest/runs/2026-12-01_111133Z_runtime-mpi-regress_062489a/RUN.md) (all injection binaries), runtime library [`2026-12-01_111113Z_runtime-lib_062489a`](../../HistoryTest/runs/2026-12-01_111113Z_runtime-lib_062489a/RUN.md) (822 passed).
- Picture injection (`MPI-3`): [`2026-12-01_101545Z_runtime-mpi-image_74f67ae`](../../HistoryTest/runs/2026-12-01_101545Z_runtime-mpi-image_74f67ae/RUN.md) (synthetic equality, refusals, real Gemma 3 4B answers "Red"; pass).
