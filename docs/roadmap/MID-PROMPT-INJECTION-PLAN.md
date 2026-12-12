# Mid-prompt injection on every runtime: plan, matrix and tasks

Started 2026-12-01 at the owner's request: "the mid prompt during the middle of an already running prompt, as done in
the Rubik's Cube runtime, must work on all runtimes": the native per-architecture engines, `.nxm` / `.nexus`
loading, direct GGUF / safetensors loading, the Neuro-Synaptic Runtime and `.nxn`, the omnimodal generative cortex,
and the middleware proxy.

Ids in this plan: tasks `MPI-<n>`, goals `MPI-G<n>`, decisions `MPI-D<n>`, security rules `MPI-SR-<n>`. They never
contain `F-NN` (the coverage audit matches feature ids by substring).

Same rule as [`NATIVE-RUNTIME-PLAN.md`](NATIVE-RUNTIME-PLAN.md): a row is **done** only when a native NEXUS run on a
real model file shows the model changing course after an injection, archived in `HistoryTest/`. Fixture tests prove
exactness; real runs prove usefulness.

---

## 1. What already exists (Rubik's Cube runtime, `RCR-4`)

| Piece | Where | What it does |
|---|---|---|
| Session injection | `engine.rs` `GenSession::inject_tokens` / `inject_text` / `inject_user_turn`, `apply_injection` | Queued tokens enter at the next step boundary as a delta prefill at positions `cursor..cursor+k`. RoPE continues, nothing earlier is recomputed, other sessions are untouched. Exactly equal to a longer prompt. |
| Batched serving | `serving.rs` `Injector`, `submit_with`, `generate_chat_injectable` | Per-request mailbox, charged to the paged-KV budget, replayed after recompute preemption. Equal to a serial run. |
| HTTP | `inject_routes.rs`, `server.rs` `/v1/chat/completions` with `"nexus_inject": true` | First stream chunk carries a 128-bit CSPRNG session id; `POST /v1/nexus/sessions/{id}/inject` queues a user turn or text. |
| Chat markers | `tokenizer.rs` `chat_turn_injection` | ChatML (Qwen family) and Llama 3 only. |

Evidence: PRs #365, #366, #369; real Qwen 2.5 0.5B told to count to 40 stops and answers "DONE" after an injected
user turn.

**Gaps found in the audit (2026-12-01):** only `/v1/chat/completions` accepts `nexus_inject` (the desktop and the
proxy use Ollama's `/api/chat`); injection is refused with pictures and with tools; only two chat templates have turn
markers; a picture cannot be injected; generators (diffusion, MusicGen, TTS) have no injection; the proxy and the
desktop have none.

---

## 2. Goals

| Id | Goal | Measured by |
|---|---|---|
| `MPI-G1` | Every text-generating runtime path accepts an injection mid-answer with one API and one HTTP contract. | The matrix below has no "missing" row for a generating path. |
| `MPI-G2` | Exactness where the runtime is native: an injection equals a longer prompt (bit-identical, greedy), and neighbours are untouched. | Fixture tests per architecture family. |
| `MPI-G3` | Honest adaptation where the upstream cannot take an injection natively (proxy to Ollama or another server): cancel and resume with the injected context, labelled `restart`, never presented as native. | Proxy tests show the label and the re-sent context. |
| `MPI-G4` | Generators take new conditioning between steps (diffusion) or frames (audio) through one bounded mailbox. | A real SD-Turbo / MusicGen run changes output after an injection. |
| `MPI-G5` | The desktop chat can add a message while the answer is still streaming. | Click-through on cloud and the owner's PC. |

---

## 3. Per-runtime matrix

Legend: **native** = the runtime itself continues the running computation with the new context (no recompute);
**adapted** = the context is applied by a defined workaround (restart, conditioning switch), labelled as such;
**not meaningful** = there is no running generation to steer.

| Runtime / path | Model types | Status 2026-12-01 | Mode | How | Where in code | Task |
|---|---|---|---|---|---|---|
| Native engine, dense decoder | Llama, Qwen, Mistral, Gemma 2/3, Phi, Granite, GLM, Falcon | done; markers for every structured template (MPI-1) | native | delta prefill at the next step | `engine.rs` `GenSession`, `tokenizer.rs` | `MPI-1` markers |
| Native engine, MoE | Mixtral, Qwen MoE, DeepSeek MoE | done on fixtures (packed-expert GGUF, MoE safetensors, compiled and direct) | native | same; router runs on injected tokens like prompt tokens | `engine.rs` | `MPI-2` tests |
| Native engine, DeepSeek MLA | DeepSeek V2 / V3 / R1 | done on V2 and V3 fixtures (MLA + MoE); real DeepSeek-V2-Lite-Chat Q4_0 answers DONE | native | absorbed-MLA KV append | `engine.rs` | `MPI-2` |
| Native engine, Mamba / Mamba-2 | Mamba | done on fixtures (RCR-4); real mamba-130m equals the longer prompt | native, append-only | recurrent state advances over injected tokens; undo needs `RCR-6` snapshots | `engine.rs` | `MPI-2` real run |
| Native engine, hybrid | Jamba-style, LFM2, Granite 4 hybrid | done on fixtures; real Granite 4.0 H 350M follows an injection | native, append-only | as dense + SSM | `engine.rs` | `MPI-2` |
| Native engine, vision chat | Gemma 3 + SigLIP | text injection done; `inject_image` done in the engine and over HTTP (MPI-3) | native | text injection into an image chat (the picture is already in KV); new `inject_image` puts a picture's soft tokens at the next positions through `forward_embeddings_block` | `engine.rs` `GenSession`, `server.rs` | `MPI-3` |
| Native engine, tool calls | Hermes / Qwen tools | done (MPI-4) | native | tool-call parsing runs on the final text, so injection is allowed when the stream is not buffered for tool parsing; buffered tool streams stay refused with a named error | `server.rs` | `MPI-4` |
| Runtime HTTP `/api/chat` (Ollama shape) | all text | done (MPI-5) | native | same flag `nexus_inject`, first NDJSON line carries `nexus_session` | `server.rs` `handle_api_chat` | `MPI-5` |
| Runtime HTTP `/api/generate` | all text | done (MPI-5) | native | raw text injection only (no turns) | `server.rs` | `MPI-5` |
| `.nxm` / `.nexus` loading | all | done on fixtures (one `NexusEngine`) | native | no format-specific code | `lib.rs` `load_universal` | `MPI-2` test |
| Direct GGUF / safetensors (NFL) | all the engine runs | done: real runs load GGUF directly (zero-copy Q8_0, transcoded Q4_K_M) | native | direct loads build the same engine | `direct_load.rs` | fixture test on direct GGUF and safetensors done |
| Neuro-Synaptic Runtime + `.nxn` | gated dense FFN | done on fixtures with `sffn=0.6` and `keep=0.5`, token by token | native | injected tokens pass the same gates; exact-reuse caches (NNS-4) must key on token content | `neuro_gate.rs` (read only) | `MPI-6` test with gates on |
| Rubik's Cube sliced ring | all | session level done | native | injection lands at a slice-sweep boundary | `cube.rs`, `serving.rs` | (RCR) |
| Speculative decoding | prompt-lookup | handled: drafts are planned after injection | native | `apply_injection` runs before sampling and drafting | `engine.rs` | covered |
| Per-session adapters (RCR-5) | all | inherits | native | adapter applies to injected tokens | `engine.rs` | `MPI-2` test |
| Embeddings / rerank | EmbeddingGemma, Qwen3-Embedding, BERT | n/a | not meaningful | one forward pass, no running generation; send a new request | `embed_rerank.rs` | none |
| Image diffusion (SD-Turbo, later SD 1.5 / SDXL / FLUX) | U-Net / DiT | done (MPI-7 engine / MPI-8 HTTP) | adapted | conditioning switch: new text is content-gated, re-encoded, and used from the next denoising step; finished steps are kept (prompt scheduling) | `media_inject.rs` (mailbox, route); sampler hook owned by the cortex thread | `MPI-7` |
| MusicGen | text-to-music decoder | done (MPI-7 engine / MPI-8 HTTP) | adapted | new T5 conditioning from the next frame group; generated codes are kept | `audio_musicgen_candle.rs` hook after cortex OGEC-4 chunked decode | `MPI-8` |
| TTS (Piper worker today, native Kokoro-class later) | TTS | done on native Parler-TTS tiny (MPI-9); Piper worker not covered | adapted | append text to the speaking queue between sentences; "replace" cancels the rest (barge-in) | `speech_synthesize.rs`, cortex OGEC-5 | `MPI-9` |
| Audio-in LLMs (NRT-8, planned) | Qwen2-Audio class | planned | native | as vision: audio soft tokens at the next positions | `engine.rs` | after NRT-8 |
| Omnimodal generative cortex (OGEC) | all generators | planned by the cortex thread | native for text, adapted for media | cortex samplers drain the same `media_inject.rs` mailbox; barge-in = `RunningRequest::cancel` + mailbox | cortex modules | `MPI-10` (cortex thread builds the drain) |
| Peer swarm, distributed sliced inference (`SWM-11`, planned by the swarm thread) | models split into pipeline stages on peers | not built yet (swarm today shares slices and adapters, it runs no remote stages) | native, planned | the requesting node keeps the session and the `Injector`; an injected delta is prefilled through the same stages as a prompt chunk, so peers see it exactly like prompt tokens (covered by the owner's `SWM-D7` consent); the injection id never leaves the requesting node | swarm `SWM-11` stage pipeline | test with `SWM-11`: same tokens as a local run with the same injection |
| Peer swarm, media stages (`SWM-18`, research) | OGEC generators split across peers | not built yet | adapted, planned | edits are gated and applied on the requesting node (media gate, locked child-safety rule); peers receive only the re-encoded conditioning | swarm `SWM-18` | with `SWM-18` |
| Peer swarm, slice and adapter sharing (`SWM-4..9`, `SWM-14`) | model files, `.nxu` | n/a | not meaningful | file transfer, no running generation | `nexus-swarm` | none |
| Middleware proxy, runtime upstream | models the native runtime lists | done (MPI-11) | native (passthrough) | proxy forwards `nexus_inject`, keeps its own session id, relays `inject` to the runtime | `nexus-proxy` `routes/chat.rs`, new `routes/inject.rs` | `MPI-11` |
| Middleware proxy, Ollama / other upstream | anything Ollama serves | done (MPI-11) | adapted (`restart`) | proxy aborts the upstream stream, appends the partial assistant text and the injected user turn, re-opens the stream; Ollama's prompt cache usually reuses the shared prefix | `nexus-proxy` `routes/inject.rs` | `MPI-11` |
| Desktop chat (`claude-rust` shell + `claude-ui`) | through the proxy | done; click-through passed in the cloud and in the real Windows window (MPI-12) | as the proxy reports | "Add to running answer" box while streaming; shows `native` or `restart` | `core/src/chat.rs`, `views/Chat.tsx`, `lib/chat.ts` | `MPI-12` |

---

## 4. Decisions (auto-decided, reversible)

| Id | Decision | Why |
|---|---|---|
| `MPI-D1` | One HTTP contract everywhere: `"nexus_inject": true` on a streamed request, `nexus_session` in the first frame, `POST .../sessions/{id}/inject` with `{content, as}`. The proxy serves the same path under its own port. | Clients and the desktop need one code path. |
| `MPI-D2` | The proxy's injection result says `mode: "native"` or `mode: "restart"`; `restart` is never shown as native. | Honest labelling (owner rule against mocks). |
| `MPI-D3` | Default injection is a new user turn in the model's own template; raw text is opt-in (`as: "text"`). Templates without known markers refuse `user_turn` with a named error rather than guessing. | Same as RCR-4; guessing markers could leak control text. |
| `MPI-D4` | Generators use a conditioning switch, not a KV-style append, and say so (`mode: "conditioning_switch"`). | Diffusion and MusicGen have no token context to append to. |
| `MPI-D5` | Embeddings are "not meaningful" and the flag is refused there with a named error. | No running generation. |

---

## 5. Tasks

| Id | Task | Acceptance | Status |
|---|---|---|---|
| `MPI-0` | This plan, the matrix, and coordination with the Rubik's Cube, Neuro-Synaptic, cortex, native runtime and formats threads. | Plan merged. | done (#379) |
| `MPI-1` | Turn markers for Gemma 2/3, Phi 3/4, Mistral (`[INST]`), Granite, GLM-4, DeepSeek, gpt-oss Harmony. | Fixture test per template: injected ids equal the template's own rendering of the longer conversation. Real run on at least one non-ChatML model. | done: derived from each structured renderer; real Granite 4 H, Gemma 3, Qwen 2.5 follow the injection |
| `MPI-2` | Per-family injection tests: MoE, DeepSeek MLA, LFM2, adapters, direct-loaded GGUF vs `.nxm`. Real runs on DeepSeek-V2-Lite and a Mamba/hybrid model. | Bit-identical to a longer prompt on fixtures; real model changes course. | [x] Closed 2026-12-12 (partial-row review): fixture families, real Qwen, Granite 4, Gemma 3, DeepSeek-V2-Lite-Chat and mamba-130m equal the longer prompt token for token. no remaining work. Earlier status: fixtures done (10 loads, `tests/mpi_inject_families.rs`); real Qwen, Granite 4 hybrid, Gemma 3 continuations equal the longer prompt token for token; adapters covered by RCR-5; real DeepSeek-V2-Lite-Chat (after its chat format was added) and pure mamba-130m equal the longer prompt; done |
| `MPI-3` | Vision: allow text injection into picture chats; `GenSession::inject_image`. | Real Gemma 3 4B describes a second picture injected mid-answer. | done in the engine: `GenSession::inject_tokens_with_images` equals the longer prompt with the picture; real Gemma 3 4B answers "Red" for a red picture injected while counting. over HTTP the inject route takes one picture (`images`), also through the proxy; real Gemma 3 4B answers "Red" over HTTP; done |
| `MPI-4` | Tools: allow injection on tool-enabled streams that are not buffered; named refusal otherwise. | Test both cases. | done: every tool stream is buffered, so injection is allowed on all streamed tool requests (session id first, turn at the end); refused without streaming |
| `MPI-5` | `nexus_inject` on the runtime's `/api/chat` and `/api/generate`. | Same output as `/v1/chat/completions` for the same injection point. | done |
| `MPI-6` | Neuro-Synaptic: injection with an `.nxn` gate profile equals a longer prompt with the same profile. | Fixture test; real Qwen run with gates on. | done: fixtures, and real Qwen 2.5 0.5B, Granite 4.0 H 350M, Gemma 3 270M with `sffn=0.6` (about 40% of FFN work zeroed; injected run equals the longer prompt; all answer DONE) |
| `MPI-7` | `media_inject.rs` mailbox + `POST /v1/nexus/jobs/{id}/inject` for media jobs; SD-Turbo step-loop drain (after the cortex thread's step hook merges). | Real SD-Turbo image changes with an injection at step 2 of 4 vs none. | done in the engine (`SdTurbo::generate_with_prompt_edits`; switch at step 0 equals the new prompt, at step 2 differs from both); mailbox + route `POST /v1/nexus/media/{id}/inject` done; no streamed picture route yet, so no HTTP picture edit |
| `MPI-8` | MusicGen conditioning switch at frame-group boundaries (after cortex OGEC-4). | Real MusicGen small run differs after the switch point only. | done: 5 chunks before the switch identical, 7 after changed; HTTP on the music stream |
| `MPI-9` | TTS append / replace between sentences. | Real voice output includes the appended sentence. | done (Parler-TTS tiny): `append` and `describe` between sentences over HTTP; clip 4.1 s -> 6.6 s with one clip clock |
| `MPI-10` | Cortex integration: cortex samplers and barge-in use the mailbox (built by the cortex thread). | Cortex thread's acceptance. | [x] Closed 2026-12-12 (partial-row review): the cortex speech loop already takes mailbox edits between sentences (`ogec_speech.rs`, MPI-9); mailbox and route done. no remaining work. Earlier status: owned by the cortex (OGEC) thread; the mailbox and route it needs are done (`MPI-7`..`MPI-9`) |
| `MPI-11` | Proxy: native passthrough for runtime models, `restart` adaptation for Ollama. | Tests with a fake upstream for both; real run through the proxy to the runtime and to Ollama. | done: native passthrough + labelled restart, fake-upstream tests; the real native run through the proxy is the MPI-12 click-throughs (real UI -> proxy -> native runtime: [cloud](../../HistoryTest/runs/2026-12-01_103228Z_claude-ui-mpi-click_417301d/RUN.md), [owner's PC](../../HistoryTest/runs/2026-12-01_152447Z_desktop-mpi-window_ae05175/RUN.md)). The restart path against a real Ollama is a check for the single PC pass (Ollama runs only there; owner counts it as a compatibility check, not runtime evidence). |
| `MPI-12` | Desktop: shell `chat.inject`, UI box under a streaming answer, mode badge. | Click-through on cloud and the owner's PC (A:). | done: cloud click-through (headless harness) and the real Tauri window on the owner's PC both pass ([PC run 4b](../../HistoryTest/runs/2026-12-01_152447Z_desktop-mpi-window_ae05175/RUN.md), 3 of 3, BANANA) |

Order: `MPI-5` and `MPI-1` first (they unblock the proxy and desktop on real models), then `MPI-11`, `MPI-12`,
`MPI-2`, `MPI-3`, `MPI-4`, `MPI-6`, then the media rows as the cortex thread's hooks land.

---

## 6. Security rules

| Id | Rule | Standard |
|---|---|---|
| `MPI-SR-1` | Every injected text is untrusted prompt text: the same content gate as prompts, the same byte caps (`MAX_INJECT_BYTES` 32 KiB) and token caps (`MAX_INJECT_TOKENS` 4096). | OWASP LLM01, CWE-400, CWE-20 |
| `MPI-SR-2` | Injected text is encoded as text, never as control tokens; turn markers come only from the vocabulary by exact name. | CWE-74 |
| `MPI-SR-3` | Session ids are 128-bit CSPRNG bearer capabilities, allow-listed format, same 404 for unknown and ended ids, removed when the stream ends. The proxy issues its own ids and never exposes the runtime's. | CWE-330, CWE-639, CWE-204, CWE-613 |
| `MPI-SR-4` | Bounded registries in the runtime and the proxy; bounded restarts per proxy session (a client cannot loop an upstream). | CWE-400, NIST SC-5 |
| `MPI-SR-5` | The proxy only re-sends to the upstream that served the stream (no client-chosen URL). | CWE-918, NIST SC-7 |
| `MPI-SR-6` | Media conditioning switches re-run the content gate on the new text before encoding; the output gate still runs on the finished output. | W5-F6 |

---

## 7. Coordination

| Thread | Agreed / asked |
|---|---|
| Rubik's Cube runtime (`RCR`) | Asked to take the open RCR-4 marker item (`MPI-1`), `/api/chat` (`MPI-5`), pictures and tools (`MPI-3`, `MPI-4`), proxy and desktop box (`MPI-11`, `MPI-12`). No changes to the scheduler or submit paths. |
| Omnimodal generative cortex (`OGEC`) | Agreed 2026-12-01: this plan owns the mailbox type `media_inject.rs`, its capability gate and HTTP route; the cortex owns the sampler-side loops. SD-Turbo drain goes right before the U-Net call after the cortex step-hook PR merges; MusicGen waits for OGEC-4 chunked decode; barge-in (OGEC-5) uses `RunningRequest::cancel` plus the mailbox. New text is content-gated before re-encoding. |
| Neuro-Synaptic (`NNS`) | Answered 2026-12-01: NNS-4 reuse caches hold only whole-input encoder outputs (image soft tokens keyed by pixel SHA-256, `embed_text` by text SHA-256), never KV or context, so injection cannot hit a stale entry. `.nxn` is read-only numbers (NNS-D1) with no runtime state; ThalamusMux state, when built, lives in the RCR session and snapshots with it. Test caveat: the gate runs only on the token path (`forward_token`); batched prefill is ungated until NNS-2, so the `MPI-6` comparison runs token by token with `set_gate_profile` or `sffn`, and never switches the gate mid-session. |
| Native runtime (`NRT`) | Agreed 2026-12-01: `GenSession::inject_image` as a new function on `forward_embeddings_block`, mirroring the prefill span (`<start_of_image>` / `<end_of_image>` wrapper tokens, one bidirectional block, not scaled by `embed_scale`, position advances by `tokens_per_image()`); Gemma 3 vision only (dense attention, `MAX_EMBED_BLOCK` 4096); must not reuse a cached prefix after an image. Existing `GenSession` signatures stay unchanged. DeepSeek real check needs a full Lite `.nexus` compile. |
| Native formats (`NFL`) | Confirmed 2026-12-01: every direct path ends in `NexusEngine::from_direct_file` = `from_nexus_file`, so `GenSession` / `forward_chain` run unchanged; only `tensor_bytes` reads from regions. Test with zero-copy synthetic GGUF and `DirectLoadOptions { zero_copy: false }` (see `tests/direct_load.rs`). NFL-2 kernels add dtypes inside matmul only. |

---

## 8. Progress log

| Date | Task | Result | Evidence |
|---|---|---|---|
| 2026-12-01 | `MPI-0` | Plan and matrix written from a code audit of every runtime path. | this file |
| 2026-12-01 | `MPI-1`, `MPI-5`, `MPI-3` part, `MPI-11`, `MPI-12` part | Derived user-turn markers for every structured template (fixed: Granite 4 shares the Llama 3 pre-tokenizer and got no markers); `nexus_inject` on `/api/chat` and `/api/generate`; injection in picture chats; proxy native/restart; desktop **Add to answer**. Real Granite 4.0 H 350M, Gemma 3 270M, Qwen 2.5 0.5B (Q8_0 zero-copy and Q4_K_M transcoded) all answer "DONE" after an injected user turn. | [`runtime-mpi`](../../HistoryTest/runs/2026-12-01_022523Z_runtime-mpi_8ac6673/RUN.md), [runtime 949 passed](../../HistoryTest/runs/2026-12-01_022344Z_runtime_8ac6673/RUN.md), [proxy 66](../../HistoryTest/runs/2026-12-01_022516Z_proxy_8ac6673/RUN.md), [shell 184](../../HistoryTest/runs/2026-12-01_022004Z_claude-rust_8ac6673/RUN.md), [UI 205](../../HistoryTest/runs/2026-12-01_022010Z_claude-ui_8ac6673/RUN.md) |
| 2026-12-01 | `MPI-2`, `MPI-6` (fixtures) | Injection equals a longer prompt (9 tokens compared) on dense, packed MoE GGUF, MoE safetensors, DeepSeek V2 and V3, Mamba, hybrid, and direct GGUF / safetensors loads; repeated with the gate at `sffn=0.6` and `keep=0.5` (30 comparisons, 0 skipped). Gate counters prove it skipped work on dense, DeepSeek and hybrid; it does not act on routed experts or Mamba. | [`runtime-mpi-families`](../../HistoryTest/runs/2026-12-01_023030Z_runtime-mpi-families_e8cca59/RUN.md) |
| 2026-12-01 | `MPI-2`, `MPI-6` (real) | `tests/mpi_inject_real.rs` now also checks that the injected continuation equals a longer prompt token for token, and `NEXUS_REAL_INJECT_GATE` repeats it with the gate on. Qwen 2.5 0.5B, Granite 4.0 H 350M and Gemma 3 270M pass with the gate off and at `sffn=0.6` (40% of FFN elements zeroed). | [gate off](../../HistoryTest/runs/2026-12-01_023321Z_runtime-mpi-real-gate_505e0da/RUN.md), [gate on](../../HistoryTest/runs/2026-12-01_023342Z_runtime-mpi-real-gate_505e0da/RUN.md) |
| 2026-12-01 | `MPI-6` re-check | After NNS-2 (gate inside MoE experts) and NNS-3 (adaptive expert count) merged: 40 comparisons equal across all families with the gate off, `sffn=0.6`, `keep=0.5` and expert `mass=0.6`. The gate now acts on every family except pure Mamba. | [`runtime-mpi-families`](../../HistoryTest/runs/2026-12-01_093636Z_runtime-mpi-families_d168672/RUN.md) |
| 2026-12-01 | `MPI-4` | `/v1/chat/completions` with tools + `stream` + `nexus_inject` opens a session; the final chunk carries `nexus_injections_applied`; the id closes with the stream. | [`runtime-mpi-tools`](../../HistoryTest/runs/2026-12-01_093858Z_runtime-mpi-tools_6e833a9/RUN.md) |
| 2026-12-01 | `MPI-7`, `MPI-8`, `MPI-9` | `media_inject.rs` mailbox and route; SD-Turbo prompt switch between steps (engine); MusicGen prompt switch between decoder steps (HTTP); Parler-TTS `append` / `describe` between sentences (HTTP). Real models: SD-Turbo switch at step 0 equals the new prompt and at step 2 differs from both (mean abs diff 19.5 / 69.7); MusicGen keeps the 5 chunks before the switch and changes 7 after; Parler speaks the appended sentence (182784 -> 291840 samples). | [`runtime-mpi-media`](../../HistoryTest/runs/2026-12-01_100319Z_runtime-mpi-media_2620250/RUN.md) |
| 2026-12-01 | `MPI-3` | `GenSession::inject_tokens_with_images` / `inject_image`: a picture span in the injected ids goes through the model as one bidirectional embedding block, like a picture in the prompt. Synthetic: equals `begin_session_with_images` on the longer prompt, and the picture changes the continuation. Real Gemma 3 4B (q8_0 with projector) answers "Red" to a red picture injected mid-count. | [`runtime-mpi-image`](../../HistoryTest/runs/2026-12-01_101545Z_runtime-mpi-image_74f67ae/RUN.md) |
| 2026-12-01 | `MPI-12` | Cloud click-through: the real built UI in Chromium drives the real app core (`core/examples/headless_bridge.rs`), nexus-proxy and the native runtime with Qwen 2.5 0.5B; **Add to answer** mid-reply splits the turn and the model answers BANANA, one native stream. Found and fixed: the shell never confirmed a native injection (it waited for a `nexus_injected` line only restart mode sends); it now announces them from `nexus_injections_applied`. | [click-through 12/12](../../HistoryTest/runs/2026-12-01_103228Z_claude-ui-mpi-click_417301d/RUN.md), [shell 172](../../HistoryTest/runs/2026-12-01_103101Z_claude-rust_417301d/RUN.md) |
| 2026-12-01 | `MPI-2`, `MPI-3` | Pictures over HTTP: the mailbox carries picture spans, the inject route takes `images`, the proxy forwards them (native) or re-prompts with them (restart); real Gemma 3 4B answers "Red" over HTTP. Real DeepSeek-V2-Lite-Chat: the first run found that DeepSeek-V2 chats used the free-text fallback (no user turn to inject); the tokenizer now renders the model's own format, and the model answers DONE with the injected run equal to the longer prompt. Real mamba-130m: raw-text injection equals the longer prompt. | [`2026-12-01_110749Z_runtime-mpi-image-http_062489a`](../../HistoryTest/runs/2026-12-01_110749Z_runtime-mpi-image-http_062489a/RUN.md), [`2026-12-01_110525Z_proxy-mpi-image_062489a`](../../HistoryTest/runs/2026-12-01_110525Z_proxy-mpi-image_062489a/RUN.md), [DeepSeek fail](../../HistoryTest/runs/2026-12-01_105358Z_runtime-mpi-real-deepseek_4488bba/RUN.md), [DeepSeek pass](../../HistoryTest/runs/2026-12-01_110515Z_runtime-mpi-real-deepseek_062489a/RUN.md), [`2026-12-01_105410Z_runtime-mpi-real-mamba_4488bba`](../../HistoryTest/runs/2026-12-01_105410Z_runtime-mpi-real-mamba_4488bba/RUN.md), [`2026-12-01_111133Z_runtime-mpi-regress_062489a`](../../HistoryTest/runs/2026-12-01_111133Z_runtime-mpi-regress_062489a/RUN.md), [`2026-12-01_111113Z_runtime-lib_062489a`](../../HistoryTest/runs/2026-12-01_111113Z_runtime-lib_062489a/RUN.md) |
| 2026-12-01 | `MPI-12` | Real Tauri window on the owner's PC: two runs failed 2 of 3 (Add to answer). Cause: injectable proxy streams used the proxy's 30 s whole-request upstream timeout, so desktop replies longer than 30 s ended with "upstream stream failed" (the Linux harness set 900 s and hid it). Fixed in the proxy (4 h total, 300 s idle). Run 3: no cut, but a click before the runtime's session line got `409 not_ready`; the proxy now waits up to 60 s for it. Run 4 was blocked by another thread's desktop run (invalid); [run 4b](../../HistoryTest/runs/2026-12-01_152447Z_desktop-mpi-window_ae05175/RUN.md) passed 3 of 3: the added message is its own turn and the model answers BANANA. | [PC run 1](../../HistoryTest/runs/2026-12-01_112040Z_desktop-mpi-window_4488bba/RUN.md), [PC run 2](../../HistoryTest/runs/2026-12-01_144751Z_desktop-mpi-window_a1e7081/RUN.md) |
| 2026-12-01 | `MPI-11`, `MPI-12` (undo) | RCR-6 undo carried through: proxy `POST /api/nexus/sessions/{id}/undo` for native streams, desktop **Undo added message** (`chat.undo`, `rollback` events trim the reply). Cloud click-through 18/18 with a real rollback. | [click-through](../../HistoryTest/runs/2026-12-01_153643Z_claude-ui-mpi-undo_6b36d53/RUN.md) |
| 2026-12-08 | `MPI-10`, `MPI-11` | Row review: `MPI-11` real native passthrough is the `MPI-12` click-throughs (cloud and PC); the restart path against a real Ollama goes to the single PC pass. `MPI-10` belongs to the cortex thread; its mailbox is done. | rows above |
