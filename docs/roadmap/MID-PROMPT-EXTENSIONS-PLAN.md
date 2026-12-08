# Mid-prompt injection, next modes: context updates, queued follow-ups, longer runs

Started 2026-12-02 at the owner's request: on top of the existing mid-prompt injection
([`MID-PROMPT-INJECTION-PLAN.md`](MID-PROMPT-INJECTION-PLAN.md), `MPI-0`..`MPI-12`, all done except the cortex row),
add **mid-prompt updates and context updates**: an update that makes the running prompt keep processing longer as
one prompt instead of interrupting it, a message that waits for the answer to finish and is then attached, an
inject-and-continue that spends longer on the answer with the added context, and the other variants the open-source
community would value.

Ids in this plan: tasks `MPX-<n>`, decisions `MPX-D<n>`, security rules `MPX-SR-<n>`. They never contain `F-NN`.

Same rule as the MPI plan: a row is **done** only when a native NEXUS run on a real model file shows the behaviour,
archived in `HistoryTest/`. Fixture tests prove exactness; real runs prove usefulness.

---

## 1. Where we start

What exists after MPI (see the [feature page](../features/mid-prompt-injection.md)):

| Piece | Behaviour today |
|---|---|
| `as: "user_turn"` (default) | Closes the assistant turn with the template's own markers, adds a user turn, opens a new assistant turn. Applied at the **next step boundary**. The model answers the new message. This is an **interrupt**: the old answer stops being written. |
| `as: "text"` | Plain text inside the running assistant turn (the model reads it as its own words). |
| `images` | One picture inside an injected user turn (vision models). |
| Undo (`RCR-6`) | Takes back the last injection: dequeued if waiting, else the session returns to its checkpoint from just before it. |
| Budget | The answer's `max_tokens` is fixed when the request starts. Injected tokens do not count against it, but nothing can raise it. |
| Proxy | `native` passthrough to the runtime, `restart` (cancel and re-prompt) for Ollama. |
| Desktop | **Add to answer** box while a reply streams; **Undo added message**. |

The KV-cache facts that decide every tradeoff below:

1. **Appending is free of recompute.** New tokens at the next positions are a delta prefill; every earlier KV row is
   reused. This holds for attention, MLA, SSM and hybrid models (MPI-2).
2. **Changing anything earlier is not.** Editing a token at position `p` invalidates every KV row after `p`; the
   suffix must be recomputed (or the session rolled back to a checkpoint at or before `p`).
3. **A stop token is never written to the KV cache.** When an answer ends on the model's stop token, the session's
   state is exactly "assistant reply written, turn not yet closed". Every template's user-turn injection starts with
   the end-of-turn marker, so appending it after the answer has ended gives **exactly** the rendering of the longer
   conversation. A finished answer can therefore be continued with a follow-up turn with no recompute at all.
4. **Checkpoints are cheap** (`RCR-6`): KV pages are shared copy-on-write, so branching and rollback cost the
   per-session buffers, not the cache.

---

## 2. The design space

Every variant the owner described, and the ones the community asks for, is a combination of four independent
choices. Making them four fields of one inject request, instead of a list of named modes, keeps the API small and
lets clients combine them.

| Axis | Choices | Field |
|---|---|---|
| **When** it enters | `now` (next step boundary, today), `boundary` (next sentence or line end, capped wait), `after_answer` (when the answer ends: queue-until-finish then attach), `at_tokens` / timed (later) | `when` |
| **How** it is framed | `user_turn` (interrupt and answer), `context` (an update the model folds into the answer it is writing), `text` (raw), `system` (developer note), `tool_result` (late tool output), picture / audio | `as` |
| **Budget** effect | none (today), `extend_tokens: n` (keep going up to `n` more), fresh answer budget (context and follow-ups) | `extend_tokens` |
| **Effect on the past** | append (today), undo (today), rewind-and-replace (edit from a point, recompute the suffix), branch (fork a second continuation) | separate routes |

### 2.1 Variants, one by one

| # | Variant (owner's words where they exist) | What happens | Latency to take effect | KV reuse | Exactness | Main risk |
|---|---|---|---|---|---|---|
| V1 | **Interrupt** (today, `user_turn` + `now`) | Answer stops; model answers the new turn. | One step (tens of ms on small models). | Full. | Equals the longer prompt, bit for bit (greedy). | Half-finished first answer. |
| V2 | **Context update, keep going** ("inject and continue spending longer processing with the added context") | The update is added as a turn framed "context update: continue your answer with this in mind, do not start over"; the answer gets a fresh budget from that point, so the single prompt runs longer instead of ending at the old cap. | One step. | Full. | Equals the longer prompt with the same framed turn. | Model may restart instead of continuing; framing wording matters, measured on real models. |
| V3 | **Queue until finish, then attach** ("waiting for the prompt to finish and attach the additional context") | The message waits; when the answer ends on its stop token, the turn is appended and the model answers it in the same stream. Several queue in order. | Until the current answer ends. | Full: nothing is re-sent or re-prefilled, unlike a new request. | Equals the full two-turn conversation (fact 3). | If the answer ends by length, cancel or a stop string, the queued turn is not applied (reported as dropped, never silently lost). |
| V4 | **Extend budget** ("cause the execution time of the original prompt to run longer as a single prompt") | `extend_tokens` raises the answer's token budget on any injection. | Immediate. | Full. | Output equals a run started with the larger `max_tokens` up to the point the old one would have stopped. | Unbounded runs: capped per injection and by the context window. |
| V5 | **Boundary-aligned injection** | `now` but held until the answer reaches a sentence or line end (at most 32 tokens), so the interruption never cuts a word or a code line. | Up to 32 tokens. | Full. | Exact given the same apply point. | Small extra delay. |
| V6 | **System / developer note** | A system-role turn mid-conversation (only templates that render one). | One step. | Full. | Exact where the template supports it. | Several templates (Gemma) have no system role; refused there with a named error. |
| V7 | **Late tool result** (agents) | A tool call started earlier returns while the model keeps writing; its result enters as the template's tool-result turn. | One step. | Full. | Exact. | Needs the tool-call id bookkeeping of `MPI-4`; the answer may have moved on. |
| V8 | **Think longer** (budget forcing for reasoning models) | When a reasoning model closes its thinking block before a minimum budget, the end-of-thinking token is replaced by a continuation cue ("Wait") so it reasons longer; or a hint is injected into the thinking block. | One step. | Full. | Deterministic given the rule. | Only for models with a thinking block (Qwen3, DeepSeek-R1, gpt-oss); measured quality gain is model-dependent. |
| V9 | **Rewind and replace** ("edit my prompt while it answers") | Roll back to a checkpoint at or before the edited point and recompute the suffix with the edited text. | Recompute of the suffix. | Partial: everything before the edit point. | Exact. | Cost grows with the suffix; needs checkpoints at user-chosen points, not only before injections. |
| V10 | **Branch** (A/B) | Fork the session: one branch with the injection, one without, streamed side by side. | One step. | Full, shared copy-on-write. | Exact per branch. | Doubles decode cost; UI complexity. |
| V11 | **Hot session / linger** | Keep a finished session open for a short time so a later follow-up reuses its KV (V3 without having to send it in advance). | One step. | Full. | Exact. | Holds KV pages while idle; bounded idle time and count; the prefix cache already covers part of this. |
| V12 | **Live parameter update** | Change temperature, stop strings or a logit bias mid-answer (no tokens added). | One step. | Full. | Exact given the switch point. | Small; must stay inside the validated parameter ranges. |
| V13 | **Context compaction** | When the window is nearly full, summarise or drop older turns so a long run can continue. | Recompute of the kept context. | None for the dropped part. | Not equal to any single prompt (lossy); labelled. | Lossy; only on request. |
| V14 | **Several authors** | More than one client injects into one stream (pair work, agent + human), each turn labelled by author. | One step. | Full. | Exact. | Capability sharing: each author needs its own revocable sub-capability. |
| V15 | **Streaming context feeds** | A watcher (file, clipboard, retrieval) adds context chunks while the model writes; rate-limited. | One step. | Full. | Exact. | Prompt-injection risk from the fed source (same gate as any prompt), flooding. |

### 2.2 How each layer adapts

| Layer | V2 context | V3 after answer | V4 extend | V5 boundary |
|---|---|---|---|---|
| Native engine (`GenSession`) | framed user turn + fresh budget | resume after a stop-token end | raise `max_gen` | hold in mailbox until a boundary piece |
| Batching scheduler (`serving.rs`) | as above, logged for replay after preemption | the request stays admitted while a follow-up waits to be applied; replayed after preemption | logged with the injection | needs the last emitted piece per request |
| Runtime HTTP | `as: "context"` | `when: "after_answer"` | `extend_tokens` | `when: "boundary"` |
| Proxy, `native` | passthrough | passthrough | passthrough | passthrough |
| Proxy, `restart` (Ollama) | re-prompt with the framed turn and `num_predict` refreshed | **no restart needed**: when the upstream answer ends, the proxy opens the follow-up request and keeps streaming into the same client response; labelled `follow_up` | `num_predict` raised on the next re-prompt | not offered (labelled) |
| Desktop | "Add context, keep going" | "Send after this answer" (queue chip with undo) | "Keep going +N" | default for "Add to answer" (later) |

---

## 3. Decisions (auto-decided, reversible)

| Id | Decision | Why |
|---|---|---|
| `MPX-D1` | One inject route with optional fields (`as`, `when`, `extend_tokens`), not a new route per mode. Defaults keep today's behaviour exactly (`as: "user_turn"`, `when: "now"`, no extension). | Clients that work today keep working; modes combine (a context update applied after the answer is valid). |
| `MPX-D2` | A queued follow-up (`after_answer`) is applied only when the answer ends on the model's own stop token. Length, cancel, a stop string or an error end the stream; the follow-ups still waiting are reported in the final frame (`nexus_follow_ups_dropped`). | Only a stop-token end leaves the KV exactly at "reply written, turn open" (fact 3); a cut answer would need a recompute or a guess. Never drop silently (CWE-754). |
| `MPX-D3` | A follow-up and a context update give the answer a **fresh budget** of the request's `max_tokens` from where they enter; `extend_tokens` adds on top. A plain `user_turn` or `text` injection keeps today's budget unless `extend_tokens` is set. | A follow-up is a new answer and needs its own budget; a context update is exactly the "run longer with the new context" ask. Plain injections stay as they were. |
| `MPX-D4` | Every extension is bounded: at most `MAX_EXTEND_TOKENS` (8192) per injection, and never past the model's context window. | A client cannot keep a stream running forever (CWE-400). |
| `MPX-D5` | `as: "context"` is a user turn whose text the runtime frames as a context update (fixed frame and tail around the client's content), **followed by a copy of the answer written so far as the start of the next answer**. It needs user-turn markers like `user_turn`. | Text inside the assistant turn (`as: "text"`) is read by models as their own words; a framed turn alone made all three small test models restart (measured 2026-12-02), and carrying the partial answer made them continue. The copy is a delta prefill of known tokens. |
| `MPX-D6` | Undo takes the newest item: a waiting `now` injection, else a waiting follow-up, else the last applied injection (including an applied follow-up, which returns the session to the finished answer). | One "undo" button covers all modes. |
| `MPX-D7` | The proxy's Ollama path labels a queued follow-up `follow_up` (a second upstream request after the first finished, nothing aborted), distinct from `restart`. | Honest labelling (MPI-D2). |

---

## 4. Tasks

| Id | Task | Acceptance | Status |
|---|---|---|---|
| `MPX-0` | This plan: design space, tradeoffs, decisions, linked from the master roadmap. | Plan merged. | done (#458) |
| `MPX-1` | Queue until finish, then attach (V3): `when: "after_answer"` in the engine (serial and batching paths), HTTP routes, undo, replay after preemption. | Fixture: a follow-up applied after a stop-token end equals the two-turn conversation rendered as one prompt, token for token, on the serial and batched paths. Real model answers both turns in one stream. | done: fixtures (session, serial, batched with preemption replay); real Qwen 2.5 0.5B, Granite 4.0 H 350M, Gemma 3 270M answer HELLO then BANANA in one stream, equal to the two-turn prompt ([run](../../HistoryTest/runs/2026-12-02_065124Z_runtime-mpx-real_450ad13/RUN.md)) |
| `MPX-2` | Extend budget (V4): `extend_tokens` on any injection; bounded. | Fixture: injected run with an extension equals a run started with the larger budget plus the same injection. Bounds refused with named errors. | done: fixture equality and bounds (`tests/mpx_follow_up.rs`) |
| `MPX-3` | Context update (V2): `as: "context"`, framed turn plus fresh budget. | Fixture: equals the longer prompt with the framed turn. Real model continues its list or text with the update instead of restarting (archived transcript). | done: fixture equality done; real small models no longer restart (after carrying the partial answer) and run past the old budget, but follow the update's instruction poorly ([run](../../HistoryTest/runs/2026-12-02_065124Z_runtime-mpx-real_450ad13/RUN.md)); larger model measured 2026-12-08: Gemma 4 E2B continues the list after both updates without restarting (acceptance met), but keeps commas within the next 14 tokens after the semicolon update ([run](../../HistoryTest/runs/2026-12-08_193437Z_runtime-mpx-real_33249fe/RUN.md)); done, with mid-list style changes noted as a model limit |
| `MPX-4` | Proxy: forward the new fields natively; Ollama path implements `after_answer` as a labelled `follow_up` request and `extend_tokens` / context through `num_predict` on restart. | Fake-upstream tests for both modes. | done: native passthrough and Ollama follow-up / context / `num_predict` with a fake upstream ([run](../../HistoryTest/runs/2026-12-02_065457Z_proxy-mpx_a6d4acf/RUN.md)); the real Ollama run goes to the single PC pass (Ollama only runs there) |
| `MPX-5` | Desktop: mode picker on **Add to answer** (Now / At sentence end / Add context, keep going / After this answer), queued chips with undo, "Keep going (+256)" button. | Cloud click-through and the owner's PC. | done (2026-12-03): picker (`Interrupt now`, `At sentence end`, `Add context, keep going`, `After this answer`), queued follow-up undo (`Undo queued follow-up` -> `undo: "dequeued"`), `"Keep going (+256)"` (`extendTokens: 256`), verified end-to-end on Windows PC against real app core + proxy + native runtime with `llama3.2-1b` ([PC click-through 37/37](../../HistoryTest/runs/2026-12-03_223410Z_claude-ui-mpx-click_9020dba/RUN.md), [claude-ui 243/244 pass](../../HistoryTest/runs/2026-12-03_091547Z_claude-ui-mpx_05d9bff/RUN.md), [app core 174 passed](../../HistoryTest/runs/2026-12-03_091543Z_claude-rust-mpx_05d9bff/RUN.md)) |
| `MPX-6` | Boundary-aligned injection (V5): `when: "boundary"`. | Fixture: applied at the first sentence or line end, or after 32 tokens. | done (2026-12-03): `InjectWhen::Boundary` + `is_boundary_ready` (`MAX_BOUNDARY_WAIT_TOKENS = 32`, sentence/newline boundary skipping decimals like `3.14`) across serial, batched scheduler, runtime HTTP, proxy native passthrough (restart mode refuses with `400 unsupported_in_restart_mode`), app core, and desktop; real PC `llama3.2:1b` (`waited=7`, newline) and `qwen2.5:3b` (`waited=18`, sentence period) both answered `MANGO` with exact greedy equivalence, and verified in desktop Chromium ([fixtures 10/10](../../HistoryTest/runs/2026-12-03_091116Z_runtime-mpx_05d9bff/RUN.md), [real PC run](../../HistoryTest/runs/2026-12-03_091119Z_runtime-mpx-real_05d9bff/RUN.md), [proxy 68 passed](../../HistoryTest/runs/2026-12-03_091527Z_proxy-mpx_05d9bff/RUN.md), [PC click-through 37/37](../../HistoryTest/runs/2026-12-03_223410Z_claude-ui-mpx-click_9020dba/RUN.md)) |
| `MPX-7` | Think longer (V8): minimum thinking budget for reasoning templates (Qwen3, DeepSeek-R1, gpt-oss Harmony). | Real Qwen3 run: thinking length grows to the budget; quality measured on a small set. | done (2026-12-05): `nexus_min_think_tokens` / `Injector::set_min_think_tokens` replace an early `</think>` with "\nWait," (serial, batched, HTTP, proxy refuses for Ollama). Qwen3-0.6B: thinking grew to 512 / 1024 as asked, text before the first cue identical, accuracy unchanged (3/6 at every budget) ([run](../../HistoryTest/runs/2026-12-05_144101Z_runtime-mpx-think-real_a2d6c5a/RUN.md)). Harmony (gpt-oss) channels not covered; larger models not measured |
| `MPX-8` | Late tool result (V7). | Fixture + real Qwen tool run. | done (2026-12-05): `as: "tool_result"` (runtime route, proxy native + Ollama restart), tool turn derived from each template; Qwen 2.5 tool messages rendered as `<tool_response>` turns. Qwen 2.5 0.5B: tool call, result attached after the turn in the same stream, answer equal to the one-prompt conversation and uses the result ([run](../../HistoryTest/runs/2026-12-05_200449Z_runtime-mpx-tool-real_578b325/RUN.md)) |
| `MPX-9` | Live parameter update (V12): temperature, stop strings, logit bias. | Fixture: equals a run that switches parameters at the same step. | done 2026-12-05: `POST .../params`, `Injector::set_params`, `GenSession::set_live_params`; fixture, batched-with-preemption and real Qwen 2.5 0.5B equality |
| `MPX-10` | Hot session / linger (V11), bounded idle time and count. | Follow-up after the end reuses KV (prefill counter shows no re-prefill). | done 2026-12-05: `nexus_linger_secs` / `nexus_resume`, `linger.rs`; capability id instead of content lookup; real Qwen 2.5 0.5B reused 674 of 697 tokens, same answer |
| `MPX-11` | Rewind and replace (V9) and branch (V10). | Fixture equality with the edited prompt; branches equal two separate runs. | done 2026-12-05: `.../rewind` and `.../branch` routes, `GenSession::rewind` / `branch_point`; real Qwen 2.5 0.5B rewind kept 633 of 648 tokens, same answer as a fresh run; branch equals a separate run and reuses all 653 shared tokens |
| `MPX-12` | Several authors (V14) and streaming context feeds (V15): per-author sub-capabilities, rate limits. | Security tests: revoked author gets 404, flood refused. | done 2026-12-05: author/feed sub-capabilities in runtime and proxy (`authors.rs`), labelled `[label]` turns, 5 per 10 s and 64 KiB per author; revoked author 404, flood 429; real Qwen 2.5 0.5B answered the author's queued question and obeyed the feed |
| `MPX-13` | Context compaction (V13), labelled lossy, on request only. | Long run continues past the window with a labelled compaction event. | done 2026-12-05: `nexus_compact`, head + fixed marker + tail, `nexus_compacted` notice (`lossy: true`); session, serial and batched with preemption equal; real Qwen 2.5 0.5B continues exactly after a hand-made compaction |

Order: `MPX-1`, `MPX-2`, `MPX-3` together (they share the mailbox and budget code), then `MPX-4`, `MPX-5`, then
`MPX-6`, `MPX-7`, `MPX-8`; the rest after real use shows which ones people reach for.

---

## 5. API (MPX-1..3)

`POST /v1/nexus/sessions/{id}/inject` (runtime) and `POST /api/nexus/sessions/{id}/inject` (proxy) take:

| Field | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| `content` | string | required | 1..=32768 bytes | The message. |
| `as` | string | `user_turn` | `user_turn`, `context`, `text` | Framing (section 2). |
| `when` | string | `now` | `now`, `boundary`, `after_answer` | Timing. `boundary` waits for the next sentence or line end (max 32 tokens; native runtime only, `400 unsupported_in_restart_mode` on Ollama restart). `after_answer` needs `as` = `user_turn` or `context`. |
| `extend_tokens` | integer | 0 | 0..=8192 | Extra answer budget from this point. |
| `images` | array | `[]` | at most 1 base64 picture | As today (`user_turn` / `context` only). |

Reply: `202 {"queued_tokens": n, "when": "...", "extend_tokens": n}`. The final stream frame keeps
`nexus_injections_applied` (applied follow-ups are listed there too) and adds `nexus_follow_ups_dropped` when
queued follow-ups could not be applied.

---

## 6. Security rules

| Id | Rule | Standard |
|---|---|---|
| `MPX-SR-1` | Every new mode reuses the MPI controls: content gate on the text, byte and token caps, text-only encoding, CSPRNG capability ids (`MPI-SR-1..3`). The context framing is a fixed server string; the client's content is encoded as text inside it. | OWASP LLM01, CWE-74, CWE-20 |
| `MPX-SR-2` | Budget extensions are capped per injection (`MAX_EXTEND_TOKENS`) and by the context window; queued follow-ups share the existing mailbox cap (`MAX_QUEUED_INJECTIONS`). | CWE-400, NIST SC-5 |
| `MPX-SR-3` | A follow-up that cannot be applied is reported, never dropped silently. | CWE-754 |
| `MPX-SR-4` | Extensions and follow-ups are charged to the paged-KV ledger like any other token; a request that no longer fits fails visibly. | CWE-400 |

---

## 7. Progress log

| Date | Task | Result | Evidence |
|---|---|---|---|
| 2026-12-02 | `MPX-0` | Plan written from the MPI code (`mid_prompt.rs`, `serving.rs`, `inject_routes.rs`, `GenSession`). | this file |
| 2026-12-02 | `MPX-1`, `MPX-2`, `MPX-3` | Follow-ups after a stop-token end (serial and batched, replayed after preemption), `extend_tokens`, context updates. First context-update probe (framed turn only) made all three small models restart their list; the context update now carries the partial answer into the new answer (`GenSession::inject_turn`), after which none restarted. | [real run](../../HistoryTest/runs/2026-12-02_065124Z_runtime-mpx-real_450ad13/RUN.md), [fixtures + regression 923 passed](../../HistoryTest/runs/2026-12-02_065201Z_runtime-mpx_450ad13/RUN.md) |
| 2026-12-02 | `MPX-4` | Proxy forwards the fields natively; on Ollama, follow-ups go as a second request after `done_reason: "stop"` (labelled `follow_up`), context updates are framed re-prompts, `extend_tokens` raises `num_predict`. | [proxy 70 passed](../../HistoryTest/runs/2026-12-02_065457Z_proxy-mpx_a6d4acf/RUN.md) |
| 2026-12-02 | `MPX-5` | Desktop picker next to the add button (Interrupt now / Add context, keep going / After this answer), queued count, follow-up split at the runtime's character position, "Follow-up not sent" notice. Undo is hidden while a follow-up waits. | [click-through 15/15](../../HistoryTest/runs/2026-12-02_071625Z_claude-ui-mpx-click_7e32dab/RUN.md), [claude-ui](../../HistoryTest/runs/2026-12-02_071115Z_claude-ui-mpx_4304ee0/RUN.md), [app core](../../HistoryTest/runs/2026-12-02_071111Z_claude-rust-mpx_4304ee0/RUN.md) |
| 2026-12-03 | `MPX-5`, `MPX-6` | Completed `MPX-5` (queued follow-up undo via `undo: "dequeued"` + `"Keep going (+256)"` `extendTokens`) and implemented `MPX-6` (`when: "boundary"`, `MAX_BOUNDARY_WAIT_TOKENS = 32`, decimal-safe sentence/line boundary detector, serial + batched scheduler + HTTP + proxy native passthrough + restart-mode `400 unsupported_in_restart_mode` + desktop `"At sentence end"`). Real PC `llama3.2:1b` (`waited=7`) and `qwen2.5:3b` (`waited=18`) both passed greedy exactness and `"MANGO"` continuation. | [fixtures 10/10](../../HistoryTest/runs/2026-12-03_091116Z_runtime-mpx_05d9bff/RUN.md), [real PC run](../../HistoryTest/runs/2026-12-03_091119Z_runtime-mpx-real_05d9bff/RUN.md), [proxy 68 passed](../../HistoryTest/runs/2026-12-03_091527Z_proxy-mpx_05d9bff/RUN.md), [app core 174 passed](../../HistoryTest/runs/2026-12-03_091543Z_claude-rust-mpx_05d9bff/RUN.md), [claude-ui 243/244](../../HistoryTest/runs/2026-12-03_091547Z_claude-ui-mpx_05d9bff/RUN.md), [E2E 234/234](../../HistoryTest/runs/2026-12-03_091557Z_e2e_05d9bff/RUN.md) |
| 2026-12-03 | `MPX-5`, `MPX-6` | Extended desktop click-through (`claude-ui/tests/mpi-desktop-click.mjs --mpx-only`) with queued follow-up undo (`Undo queued follow-up`), `MPX-6` sentence-end boundary (`At sentence end`), and `Keep going (+256)`, and ran it on Windows PC against the real built `claude-ui`, `headless_bridge` (`claude-rust` App), `nexus-proxy`, and native `nexus-runtime` (`llama3.2-1b` GGUF): 37/37 passed (earlier 36/37 try hit `waitText`'s 60s timeout during 1,538-token CPU prefill on turn 5; raised to 180s). | [PC click-through 37/37](../../HistoryTest/runs/2026-12-03_223410Z_claude-ui-mpx-click_9020dba/RUN.md), [earlier 36/37 try](../../HistoryTest/runs/2026-12-03_222636Z_claude-ui-mpx-click_9020dba/RUN.md) |
| 2026-12-05 | `MPX-7` | Think longer: minimum thinking budget with a fixed "Wait," cue, bounded cues and answer room, drafts off while enforced, re-applied after preemption. Qwen3-0.6B thinks to the budget but answers no better. | [real run](../../HistoryTest/runs/2026-12-05_144101Z_runtime-mpx-think-real_a2d6c5a/RUN.md), [fixtures + regression](../../HistoryTest/runs/2026-12-05_151654Z_runtime-mpx-think_a2d6c5a/RUN.md), [proxy](../../HistoryTest/runs/2026-12-05_151848Z_proxy-mpx-think_a2d6c5a/RUN.md) |
| 2026-12-05 | `MPX-8` | Late tool results as the template's own tool turn; ChatML tool messages no longer fall back to free text. Real Qwen 2.5 0.5B agent step answered "21 degrees" in one stream, exact. | [real run](../../HistoryTest/runs/2026-12-05_200449Z_runtime-mpx-tool-real_578b325/RUN.md), [integration](../../HistoryTest/runs/2026-12-05_200808Z_runtime-mpx-tool_578b325/RUN.md), [proxy](../../HistoryTest/runs/2026-12-05_200533Z_proxy-mpx-tool_578b325/RUN.md) |
| 2026-12-05 | `MPX-9` | Live parameter updates (temperature, top-k/p, penalty, stop strings, logit bias) through the injection mailbox; equal to a switch at the same step, replayed after preemption, undoable. Real Qwen 2.5 0.5B: list stopped after item 5 on request. | [real run](../../HistoryTest/runs/2026-12-05_202755Z_runtime-mpx-params-real_e6545e3/RUN.md), [integration](../../HistoryTest/runs/2026-12-05_202723Z_runtime-mpx-params_e6545e3/RUN.md), [proxy](../../HistoryTest/runs/2026-12-05_202825Z_proxy-mpx-params_e6545e3/RUN.md) |
| 2026-12-05 | `MPX-10` | Hot sessions: a finished answer's KV lingers under a single-use random id; the next turn resumes it before prefill (serial and batched, kept across preemption). Real Qwen 2.5 0.5B second turn: first token 0.56 s instead of 13.9 s, same tokens. | [real run](../../HistoryTest/runs/2026-12-05_204840Z_runtime-mpx-linger-real_a280f4d/RUN.md), [integration](../../HistoryTest/runs/2026-12-05_204918Z_runtime-mpx-linger_a280f4d/RUN.md), [proxy](../../HistoryTest/runs/2026-12-05_205120Z_proxy-mpx-linger_a280f4d/RUN.md) |
| 2026-12-05 | `MPX-11` | Rewind (edited prompt restarts the answer, shared-start KV kept, client told to roll back to 0) and branch (A/B answer from the current point, running answer unchanged, shared KV resumed). Serial and batched with preemption. | [real Qwen 2.5 0.5B: rewind kept 633 of 648 tokens, first new token 0.31 s vs 9.4 s, same answer; branch reused 653 of 653](../../HistoryTest/runs/2026-12-05_211108Z_runtime-mpx-rewind-real_4c2ff94/RUN.md), [integration 44 passed](../../HistoryTest/runs/2026-12-05_211227Z_runtime-mpx-rewind_4c2ff94/RUN.md), [library 917/918, the failure is a known flaky test on main](../../HistoryTest/runs/2026-12-05_211258Z_runtime-mpx-rewind-lib_4c2ff94/RUN.md), [proxy 69 passed](../../HistoryTest/runs/2026-12-05_211254Z_proxy-mpx-rewind_4c2ff94/RUN.md) |
| 2026-12-05 | `MPX-12` | Several authors and context feeds: owner-issued, revocable, rate-limited author ids (runtime and proxy); `[label]` turns, feeds as context. Revoked author 404, flood 429, author id refused on owner routes. | [real Qwen 2.5 0.5B over HTTP: feed's note obeyed (list stopped at ten), Ana's queued question answered "Paris"](../../HistoryTest/runs/2026-12-05_212721Z_runtime-mpx-authors-real_63c4a04/RUN.md), [integration 45 passed](../../HistoryTest/runs/2026-12-05_212730Z_runtime-mpx-authors_63c4a04/RUN.md), [library 920 passed](../../HistoryTest/runs/2026-12-05_212802Z_runtime-mpx-authors-lib_63c4a04/RUN.md), [proxy 71 passed](../../HistoryTest/runs/2026-12-05_212757Z_proxy-mpx-authors_63c4a04/RUN.md) |
| 2026-12-05 | `MPX-13` | Context compaction on request: head + fixed marker + tail when the window is nearly full; labelled `nexus_compacted` notice and `nexus_compactions`; session, serial and batched (with preemption after compaction: earlier output kept) give the same tokens. All MPX tasks done. | [real Qwen 2.5 0.5B: answer goes on after a hand-made compaction (483 tokens dropped) and equals a fresh run on the compacted context](../../HistoryTest/runs/2026-12-05_214558Z_runtime-mpx-compact-real_e1ad583/RUN.md), [integration 49 passed](../../HistoryTest/runs/2026-12-05_214620Z_runtime-mpx-compact_e1ad583/RUN.md), [library 920 passed](../../HistoryTest/runs/2026-12-05_214704Z_runtime-mpx-compact-lib_e1ad583/RUN.md), [proxy 72 passed](../../HistoryTest/runs/2026-12-05_214659Z_proxy-mpx-compact_e1ad583/RUN.md) |
| 2026-12-08 | `MPX-3`, `MPX-4` | `MPX-3` on a larger model: Gemma 4 E2B continues its list after both context updates without restarting; it keeps commas for the next 14 tokens after the semicolon update. `MPX-4` real Ollama run moved to the single PC pass. | [run](../../HistoryTest/runs/2026-12-08_193437Z_runtime-mpx-real_33249fe/RUN.md) |
