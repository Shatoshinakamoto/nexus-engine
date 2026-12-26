# Mid-prompt extensions: follow-ups, context updates, longer answers

Plan: [`docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md`](../roadmap/MID-PROMPT-EXTENSIONS-PLAN.md) (ids `MPX-<n>`).
Built on [mid-prompt injection](mid-prompt-injection.md) (`MPI`) and the Rubik's Cube runtime's Safe Mutation
Windows (`RCR-4`).

## 1. Overview

Mid-prompt injection lets you add a message to an answer that is still streaming. Until now that message always
**interrupted** the answer at the next token. This adds four ways to steer a running answer (2026-12-02 .. 2026-12-03):

| Task | Field | What you get |
|---|---|---|
| `MPX-1` | `"when": "after_answer"` | **Queue until finish, then attach.** The message waits until the answer ends on the model's own stop token. Then it is added as the next user turn and the model answers it in the **same stream**, reusing everything already in the KV cache (no re-sent conversation, no re-prefill). Several follow-ups are answered one after another. |
| `MPX-2` | `"extend_tokens": n` | **Run longer.** Any injection can raise the answer's token budget by up to 8192 tokens, so the same prompt keeps going instead of being cut at its original `max_tokens`. |
| `MPX-3` | `"as": "context"` | **Context update, keep going.** The message is added as a turn ("Context update: ... Continue your previous answer from exactly where it stopped, with this in mind. Do not repeat anything you already wrote."), then the answer written so far is **carried** into the new answer, so the model picks up mid-sentence instead of starting over. The answer gets a fresh budget from that point. |
| `MPX-6` | `"when": "boundary"` | **At sentence or line end (capped).** Holds the injection in the mailbox until the emitted text hits a newline or sentence-ending punctuation (`.`, `!`, `?`, skipping decimals like `3.14`), or at most `MAX_BOUNDARY_WAIT_TOKENS` (`32`) tokens, so the interruption never cuts mid-word or mid-line. Native runtime only (`400 unsupported_in_restart_mode` in proxy Ollama restart mode). |

A tool result can be injected too (2026-12-05):

| Task | Field | What you get |
|---|---|---|
| `MPX-8` | `"as": "tool_result"` | **Late tool result.** The output of a tool the model called is added as the template's own tool turn (Qwen's `<tool_response>` inside a user turn, Llama 3's tool header, each structured template's form) and the model answers with it. With `"when": "after_answer"` it waits for the tool-call turn to end and is answered in the same stream: an agent loop without re-sending the conversation. |
| `MPX-9` | `POST .../params` | **Live parameter update.** Change temperature, top-k, top-p, repetition penalty, the stop strings or a logit bias while the answer is written. No token is added; the answer continues from the same point under the new settings (for example "stop after item 5" or "never write this word again"). |
| `MPX-10` | `nexus_linger_secs`, `nexus_resume` | **Hot session.** When an answer ends, its KV (prompt and answer) is kept for up to 10 minutes under a random id. The next turn names that id and starts from it, so the whole earlier conversation is not prefilled again, even though the follow-up was written after the stream ended. |
| `MPX-11` | `POST .../rewind`, `POST .../branch` | **Rewind and branch.** *Rewind:* edit the prompt while the answer is written; the answer starts over for the edited prompt, keeping the KV of the part that did not change. *Branch:* ask "what if I added this here?" at the current point; the running answer goes on unchanged and the branch's answer comes back separately, starting from the shared KV (A/B comparison without a second prefill). |
| `MPX-12` | `POST .../authors`, `POST /v1/nexus/authors/{id}/inject` | **Several authors and context feeds.** The stream's owner hands out author ids: a person (pair work, agent + human) adds turns, a feed (file watcher, clipboard, retrieval) adds context chunks, each shown as `[label] text`. Every author has its own rate limit and the owner can revoke it at any time. |
| `MPX-13` | `nexus_compact` | **Context compaction (lossy, on request only).** When the context window is nearly full, the middle of the context is left out (a fixed marker says how many tokens) and the answer goes on up to `max_tokens` instead of ending at the window. The stream says so (`nexus_compacted`, `lossy: true`). |

A sixth knob is set when the request starts rather than injected (2026-12-05):

| Task | Field | What you get |
|---|---|---|
| `MPX-7` | `"nexus_min_think_tokens": n` | **Think longer.** For models with a `<think>` block (Qwen3, Qwen3.5, DeepSeek-R1 distills, GLM-4.5+), an end of thinking (`</think>`) that comes before `n` thinking tokens is replaced by a short cue ("\nWait,"), so the model keeps reasoning before it answers ("budget forcing", as in the s1 paper). Up to 16384 tokens and 16 cues per answer. |
| `BML-11` | `"nexus_max_think_tokens": n` | **Thinking cap.** For the same models: once a thinking block holds `n` tokens, the next token is replaced by the model's own `</think>`, so a model that reasons in circles still answers inside `max_tokens`, and a long silent stretch behind a tunnel ends. 1 to 16384, never below `nexus_min_think_tokens`. The reply's `nexus_think` carries `"capped"`. Up to the cap a greedy answer is exactly the uncapped answer; an unused cap changes nothing. With a minimum as well, a "Wait," cue that has started is written whole, so thinking can end a few tokens after the cap. Refused together with `response_format` / `format`. On `/v1/messages` a client sets it with Anthropic's own field, `"thinking": {"type": "enabled", "budget_tokens": n}`; a gateway sends it in the header `x-nexus-think-budget`. |

They combine: a context update can also wait for the answer to end (`"as": "context", "when": "after_answer"`),
and any of them can carry `extend_tokens`.

## 2. How it works

```mermaid
sequenceDiagram
    participant C as Client
    participant R as Runtime route
    participant M as Injector mailbox
    participant S as GenSession / scheduler
    C->>R: POST /v1/nexus/sessions/{id}/inject {content, as, when, extend_tokens}
    R->>R: validate, content gate, encode with the model's turn markers (+ context frame)
    alt when = now
        R->>M: queued (next step boundary)
        M->>S: inject tokens, then budget change (fresh / +n)
    else when = after_answer
        R->>M: deferred (follow-up queue)
        S->>S: answer ends on its stop token
        M->>S: re-open session, inject the turn, fresh answer budget
        S-->>C: nexus_follow_up {tokens, at_bytes, at_chars}, then the follow-up answer
    end
    S-->>C: final frame: nexus_injections_applied, nexus_follow_ups_applied, nexus_follow_ups_dropped
```

**Why a follow-up costs nothing to attach.** When the model samples its stop token, the session ends without writing
that token to the KV cache. The cache then holds exactly "assistant reply written, turn not closed yet". Every
template's user-turn injection starts with the end-of-turn marker (`chat_turn_injection`, MPI-1), so appending it
gives the same tokens as rendering the whole two-turn conversation as one prompt. `GenSession::can_follow_up` is true
only after such an end; `reopen_for_follow_up` refuses every other end (length, cancel, a stop string, an error),
because a cut answer would need a recompute.

**Why a context update continues instead of restarting.** A plain user turn makes the model write a *new* answer,
and small models then start their list or text over. A context update therefore appends the turn **and a copy of
the answer written so far** as the start of the next answer (`GenSession::inject_turn` with `carry_answer`). The
model sees its own partial answer already begun after the update and continues it. The copy is a delta prefill of
tokens the session already holds (nothing earlier is recomputed); the client receives only the new tokens, so its
text stays one continuous answer. The session tracks where the current answer starts (`answer_start`), so a second
update carries only the answer since the first one. A first try without the copy (2026-12-02) made all three small
models restart their list.

**Engine pieces** (`crates/nexus-runtime/src`):

| Piece | Where | Role |
|---|---|---|
| `GenSession::can_follow_up`, `reopen_for_follow_up` | `engine.rs` | Detect a stop-token end; re-open with a fresh budget of `answer_budget` tokens. |
| `GenSession::extend_budget`, `refresh_budget` | `engine.rs` | Raise the budget by `n` (at most `MAX_EXTEND_TOKENS`, bounded by the context window) or to `answer_budget` from here. |
| `GenSession::inject_turn` | `engine.rs` | Queue a turn, mark where the next answer starts, and (context update) carry the answer so far after it (at most `MAX_INJECT_TOKENS` in the mailbox; a longer answer carries its last tokens). |
| `InjectWhen`, `InjectKind`, `InjectBudget`, `Injector::inject_kind` / `inject_with` | `serving.rs` | One call for every mode (`Text`, `Turn`, `ContextTurn`); follow-ups go to a separate bounded queue. |
| `Injector::follow_ups_applied_at`, `follow_ups_pending` | `serving.rs` | Where follow-ups entered; follow-ups left over when the request ended. |
| Serial path | `mid_prompt.rs` `drive` | After a stop-token end, takes the oldest follow-up, checkpoints, applies it, continues. |
| Batching scheduler | `serving.rs` `scheduler_thread` | A request that ended on its stop token with a follow-up waiting stays admitted; the next tick charges the follow-up to the paged-KV ledger, checkpoints, applies it. The follow-up is logged, so a recompute preemption replays it at the same point. |
| Route | `inject_routes.rs` | Fields `when`, `extend_tokens`, `as: "context"`; `context_update_text` (fixed frame and tail). |
| Stream notices | `inject_routes.rs` `RollbackTracker::sync`, `server.rs` | `nexus_follow_up` line where a follow-up's answer begins (all three streaming routes). |

**Think longer (`MPX-7`).** `GenSession::set_min_think_tokens(n)` looks up the model's `<think>`/`</think>` ids
(`RuntimeTokenizer::think_markers`) and works out whether the prompt already left a thinking block open. While the
model is inside a block, the session counts its tokens. When the sampler picks `</think>` before `n` tokens, the
session writes the first token of the fixed cue `THINK_CONTINUE_CUE` ("\nWait,") instead and queues the rest of the
cue as forced tokens, which go through the model and to the client exactly like sampled ones. So the context is the
same as if the model had written "Wait," itself, and the output before the first cue is identical to a run without a
budget. Bounds: at most `MAX_THINK_EXTENSIONS` (16) cues per answer, and a cue is only written while the answer budget
still has `THINK_ANSWER_ROOM` (64) tokens after it, so the answer is never starved. Speculative drafts are off while
the budget is enforced (a drafted `</think>` would skip the check). The budget belongs to the request
(`Injector::set_min_think_tokens`, applied when the serial session starts and at every scheduler admission), so a
recomputed request after a preemption produces the same text. The last frame of a stream and a buffered reply carry
`nexus_think {tokens, cues, capped}`.

**Late tool results (`MPX-8`).** `RuntimeTokenizer::tool_result_injection` derives the ids from the model's own
renderer, like the user-turn injection (MPI-1): it renders `[user, assistant, tool]` twice with two different replies
and keeps the shared tail. So the injected turn is exactly what the template writes for a `tool` message, and the
continuation equals the whole conversation rendered as one prompt (checked token for token on Qwen 2.5). For ChatML
templates with Hermes tools (Qwen 2.5), tool messages are now rendered as the model's template does: adjacent tool
results grouped in one user turn, each in `<tool_response>` tags that are vocabulary tokens, with the tool output
encoded as text. Before this change a ChatML conversation with a `tool` message fell back to the free-text format.

**Live parameter updates (`MPX-9`).** `POST /v1/nexus/sessions/{id}/params` queues a `LiveParams` value in the same
ordered mailbox as injections (`Injector::set_params`, `"when": "now"` or `"boundary"`). At the step boundary the
session checks the whole update against the request rules (`GenParams::validate`, the model's stop strings plus the
new ones, the logit-bias ids against the vocabulary) and only then switches (all or nothing). No token enters the
context and the random stream continues, so the answer equals a session that switched at the same step (fixture and
real-model checks, also on the batching scheduler with preemption replaying the update). A logit bias is added to a
copy of the logits before sampling. Speculative drafts are exact only for plain greedy decoding, so an update that
adds a temperature, a repetition penalty or a bias turns drafting off for the rest of the answer. `max_tokens` and
`seed` cannot change here (use `extend_tokens`). The stream's first line carries `nexus_params_url`.

**Hot sessions (`MPX-10`).** A request with `nexus_linger_secs` (1..=600) keeps its session when the answer ends:
`GenSession::linger` stores the token ids that are in the KV cache (prompt plus answer) and the KV pages (shared
copy-on-write, no copy) in a per-model `LingerStore` next to the prefix cache, under a 128-bit id from the OS random
source. The final frame (streamed or not) returns `nexus_linger {id, tokens, expires_in_secs}`. The next request
sends `nexus_resume: "<id>"`; before its prompt is prefilled, the session takes that entry (once), cuts the KV to the
tokens its prompt shares with the stored conversation (the last prompt token is always recomputed) and prefills only
the rest. The final frame reports `nexus_resumed_tokens`. On the batching scheduler the taken KV is kept with the
request, so a recompute after preemption reuses it again. Unlike the prefix cache, an entry is reachable only by its
id, so one client cannot reuse or time another's conversation. Entries expire, are bounded by count
(`NEXUS_LINGER_SESSIONS`, default 4, at most 16) and tokens (`NEXUS_LINGER_TOKENS`, default 65536), and are dropped
whenever weights, adapters or gates change. SSM and hybrid models, session adapters and picture prompts do not
linger (their state cannot be cut back to a shared prefix). In zero-retention ephemeral mode nothing lingers: the
request is answered as usual, without `nexus_linger`.

**Rewind and branch (`MPX-11`).** `POST /v1/nexus/sessions/{id}/rewind` takes `messages` (rendered with the
model's chat template) or `prompt` (raw text). The route tokenizes it and queues a rewind; at the next step boundary
`GenSession::rewind` makes a new session for the edited prompt that keeps the KV of the longest common prefix with
the current context (copy-on-write pages, the last prompt token recomputed for logits) and prefills only the rest.
The stream gets `nexus_rollback` with `tokens: 0` (drop what was received), then the new answer; earlier
injections, undo points and replay logs of the old answer are dropped. On the batching scheduler the paged-KV
ledger is cut to zero and charged for the new prompt, so a rewind that no longer fits fails visibly.
`POST /v1/nexus/sessions/{id}/branch` takes `content` and `as` like `inject`. At the next boundary the stream keeps
its exact point with `GenSession::branch_point` (the same store as hot sessions, a single-use id that never leaves
the runtime) and goes on unchanged. The branch request then runs "context so far + added content" as a separate
request that resumes that KV, and answers `200 {response, done, done_reason, nexus_branch {from_tokens,
resumed_tokens}}` once the branch is finished. Recurrent (SSM/hybrid) models, adapters and picture prompts refuse
both (their state cannot be cut back).

**Several authors and feeds (`MPX-12`).** The owner (holder of the session id) calls
`POST /v1/nexus/sessions/{id}/authors {"label", "feed"}` and gets `201 {author_id, label, feed, inject_url}`. The
author id is a second random 128-bit id that only reaches `POST /v1/nexus/authors/{author_id}/inject`
(`content`, `as`: `user_turn` or `context`, `when`). The route checks the author's sliding-window limit (5 injections
and 64 KiB per 10 s), writes the text as `[label] content` and hands it to the normal inject path (same size cap,
content gate and text-only encoding). A feed's chunks always go in as context updates. The owner lists authors with
`GET .../authors` (labels only, never ids) and revokes one with `DELETE .../authors/{author_id}`. All authors of a
stream are removed when it ends. The proxy has the same routes under `/api/nexus/...` and runs them itself, so they
work for runtime and Ollama (restart) streams.

**Context compaction (`MPX-13`).** A request with `nexus_compact: true` (or `{"keep_head", "keep_tail"}`; defaults
an eighth and a quarter of the window, together at most half) is checked at every step boundary: when at most 8
positions of the window are left and the answer still wants more than fits, `GenSession::compact` builds a new
context. That context is the first `keep_head` tokens (system prompt, start of the first turn), then the fixed
marker `[... N earlier tokens were left out here to fit the context window ...]`, then the last `keep_tail` tokens.
It reuses the KV of the head and computes the marker and tail again. Sampling state, output, stop strings, live
settings and timing carry over, so the stream just goes on; the answer is then bounded by `max_tokens`. It never
compacts while text is held back for a stop string or a split character. On the batching scheduler the ledger is cut
and re-charged, and a recompute after preemption starts from the compacted context, putting the earlier output back
in front of its result. The stream gets a `nexus_compacted` notice (`tokens`, `dropped`, `kept`, `lossy: true`) and
every final frame lists `nexus_compactions`. At most 32 compactions per answer. It is not a summary: the middle is
dropped, not rewritten.

**Undo** (`POST .../undo`) takes the newest item: a waiting `now` injection, else a waiting follow-up, else the last
applied injection. Undoing an applied follow-up returns the session to the finished answer, so the request ends
there.

## 3. How it is secure

Threat model: the client that opened the stream holds the session id (a bearer capability) and sends untrusted text
and numbers. Risks are prompt injection through the added text, control-token forgery, unbounded runs or queues, and
silent loss of a queued message.

| Control | Standard |
|---|---|
| The added text passes the same content gate as a prompt and is encoded as text; the context frame and tail are fixed server strings around the client's text; turn markers come only from the vocabulary; the carried answer is the session's own output. | OWASP LLM01, CWE-74 |
| `as` and `when` are allow-listed; raw text cannot wait for the answer (it would not close the turn). Unknown fields are refused (`deny_unknown_fields`). | CWE-20, ASVS V5.1 |
| `extend_tokens` is capped at 8192 per injection (route, injector and session each check) and every budget is bounded by the model's context window. | CWE-400, NIST SC-5 |
| Follow-ups share the per-request queue cap (`MAX_QUEUED_INJECTIONS` = 16) and are charged to the paged-KV ledger like any token; a request that no longer fits fails visibly. | CWE-400 |
| A follow-up is attached only after a stop-token end (fails closed otherwise); unattached follow-ups are reported in `nexus_follow_ups_dropped`, never dropped silently. A cancelled request never resumes. | CWE-754 |
| Same capability ids, uniform 404 and RAII removal as MPI. | CWE-330, CWE-639, CWE-204, CWE-613 |
| A tool result is untrusted text: it passes the prompt content gate, is encoded as text inside the template's tool turn (a typed `</tool_response>` or `<|im_end|>` stays text), and takes no picture. | CWE-74, OWASP LLM01, CWE-20 |
| `nexus_min_think_tokens` is capped at 16384 (route, injector, session); at most 16 cues per answer and only while 64 answer tokens remain, so it cannot loop or hold a request past `max_tokens`. The cue is fixed server text. A model without a thinking block refuses the field; the proxy range-checks it and refuses it for Ollama-served models instead of ignoring it. A request without an open injection gets a private injector with no capability id. | CWE-400, CWE-835, CWE-74, CWE-754, CWE-20 |
| `nexus_max_think_tokens` (BML-11) is range-checked at the proxy, the route, the injector and the session (0..=16384, not below the minimum); it can only shorten a request. The forced token is the model's own end-of-thinking marker, never client text. Refused for models without a thinking block, for audio prompts, for JSON-constrained answers (a marker inside the JSON would break it) and (at the proxy) for Ollama-served models. Anthropic's `thinking.budget_tokens` must be a whole number above 0; it is lowered to 16384 at most, and it is left out where a cap cannot work, because its client cannot know whether the model has a thinking block. A request body cannot set the internal field that carries it. The header `x-nexus-think-budget` is the same kind of wish; it must hold one whole number from 1 to 1,000,000, and a second value is refused, because it would be unclear which one counts. | CWE-20, CWE-400, CWE-74, CWE-754, CWE-915 |

| Live parameter updates pass the same validation as a new request and are applied all or nothing; `seed` and `max_tokens` cannot change; logit-bias keys must be decimal token ids inside the vocabulary, at most 300 entries, values finite within -100..100; unknown fields are refused (the proxy rebuilds the body from allow-listed fields and passes back only allow-listed answer fields). An update adds no content to the context, so there is nothing for the content gate to read. | CWE-20, CWE-129, CWE-400, NIST SI-10 |
| Hot sessions: the linger id is 128 bits from the OS CSPRNG, returned only to the requesting client, compared in constant time and used once; there is no lookup by content, so another client cannot reuse or probe the conversation (the shared prefix cache can be timed; this store cannot). Idle time is capped at 600 s and the store at 16 entries and a token budget; entries are dropped when weights or gates change. `nexus_resume` is format-checked (32 lower-case hex) at the runtime and the proxy; the proxy refuses both fields for Ollama-served models. An unknown or used id reuses nothing and the request runs normally. | CWE-330, CWE-639, CWE-208, CWE-200, CWE-400, CWE-664, CWE-20 |
| Rewind and branch use the stream's capability id and the uniform 404. A rewind body is at most 512 KiB of text in 1..=256 messages with allow-listed roles (`system`, `user`, `assistant`, `tool`), every text passes the prompt content gate and is rendered by the model's own template; the new prompt is capped at 131072 tokens and charged to the KV ledger. A branch's content is capped like an injection, `as` is allow-listed, the branch's answer passes the output gate, at most 4 branch requests wait per stream and each waits at most 30 s. The branch point's id stays inside the runtime and is used once. The proxy relays both only for runtime streams, rebuilds the body from allow-listed fields, caps the rewind body and refuses Ollama-served streams. | CWE-639, CWE-204, CWE-20, CWE-400, CWE-74, OWASP LLM01 |
| Authors: each author id is its own 128-bit CSPRNG capability that reaches one stream and only the labelled inject action (no raw text, pictures, budget changes, undo, params, rewind, branch or new authors). Only the owner can add, list or revoke, and a list never shows ids. Revoked, unknown, malformed and ended ids get the same 404. Labels are allow-listed (1..=32 of letters, digits, space, `-`, `_`, `.`), so a label cannot hold turn markers or new lines. Limits are at most 8 authors per stream and 1024 overall, and 5 injections and 64 KiB per author per 10 s (`429` with `Retry-After`). Authors end with their stream. | CWE-330, CWE-639, NIST AC-6, CWE-204, CWE-20, CWE-74, CWE-400, NIST SC-5, CWE-613 |
| Compaction only happens when the request asks for it (it changes what the model sees). Sizes are checked against the window (tail at least 32, head plus tail at most half), at most 32 compactions per answer, the marker is fixed server text, and every compaction is reported (stream notice and final frame) so a client cannot mistake the answer for one written with the whole context. The proxy allow-lists the field's shape and refuses it for Ollama-served models; audio prompts refuse it. | CWE-20, CWE-400, CWE-835, CWE-74, CWE-754 |

This follows the project's secure-coding rules; it is not a formal compliance assessment.

## 4. How to use it

Every request with a JSON body needs the header `Content-Type: application/json`; without it the runtime answers 415.
Open an injectable stream (any of `/v1/chat/completions`, `/api/chat`, `/api/generate`) as before:

```bash
curl -N http://127.0.0.1:11436/api/chat -H 'Content-Type: application/json' \
  -d '{"model":"qwen","stream":true,"nexus_inject":true,
  "messages":[{"role":"user","content":"Reply with only the word HELLO."}]}'
# first line: {"nexus_session":"<32 hex>", ...}
```

Queue a follow-up that is answered after this answer, in the same stream:

```bash
curl http://127.0.0.1:11436/v1/nexus/sessions/<id>/inject -H 'Content-Type: application/json' \
  -d '{"content":"Now reply with only the word BANANA.","when":"after_answer"}'
# -> 202 {"queued_tokens":n,"when":"after_answer","extend_tokens":0}
# stream: ...HELLO, then {"nexus_follow_up":{"tokens":2,"at_bytes":5,"at_chars":5}}, then BANANA
```

Add context and keep going (fresh budget), or just let the answer run longer:

```bash
curl http://127.0.0.1:11436/v1/nexus/sessions/<id>/inject -H 'Content-Type: application/json' \
  -d '{"content":"Also cover the Windows case.","as":"context"}'
curl http://127.0.0.1:11436/v1/nexus/sessions/<id>/inject -H 'Content-Type: application/json' \
  -d '{"content":" (continued)","as":"text","extend_tokens":512}'
```

Fields of the inject body:

| Field | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| `content` | string | required | 1..=32768 bytes | The message. |
| `as` | string | `user_turn` | `user_turn`, `context`, `text` | Interrupt with a turn, context update with fresh budget, raw text. |
| `when` | string | `now` | `now`, `boundary`, `after_answer` | `boundary` waits for a sentence/line end (max 32 tokens; native runtime only, `400 unsupported_in_restart_mode` on restart). `after_answer` needs `user_turn` or `context`. |
| `extend_tokens` | integer | 0 | 0..=8192 | Extra answer budget from this point. |
| `images` | array | `[]` | 1 base64 picture | Vision models; `user_turn` or `context`. |

Final frame fields: `nexus_injections_applied` (all injections, follow-ups included), `nexus_follow_ups_applied`
(emitted-token counts where follow-ups entered), `nexus_follow_ups_dropped` (follow-ups that could not be attached).
In-stream: `nexus_follow_up` `{tokens, at_bytes, at_chars}` marks where the follow-up's answer starts in the text
received so far, so a client can split the reply into two turns.

Library use:

```rust
use nexus_runtime::serving::{InjectBudget, InjectWhen};
let inj = engine.new_injector();
let turn = engine.tokenizer().chat_turn_injection("Now say BANANA.").unwrap();
inj.inject_with(&turn, Vec::new(), InjectWhen::AfterAnswer, InjectBudget::default())?;
let r = engine.generate_chat_injectable(&messages, &params, &inj, |_, _| true)?;
```

Through the proxy (`MPX-4`), the same body works on `POST /api/nexus/sessions/{id}/inject`. For models the NEXUS
runtime serves it is passed through. For Ollama (restart mode) a follow-up waits until Ollama's answer ends with
`done_reason: "stop"` and is then sent as a second request into the same client response (reply
`{"mode": "follow_up"}`, a `nexus_follow_up` line marks the start); a context update is a framed user turn on the
re-prompt (Ollama cannot carry the partial answer into its next answer, so a small model may restart there);
`extend_tokens` raises `options.num_predict` of the next request.

In NEXUS Desktop (`MPX-5`), while a reply streams the composer shows a picker next to the add button:

| Picker choice | Button | What is sent | What the chat shows |
|---|---|---|---|
| Interrupt now | Add to answer | `as: user_turn`, `when: now` (as before) | Your turn now, the rest of the reply after it. |
| At sentence end | Add at sentence end | `as: user_turn`, `when: boundary` (native streams) | Waits for sentence/line end (up to 32 tokens), then adds your turn. |
| Add context, keep going | Add context | `as: context` | A turn "Context update: …"; the reply continues in a new turn after it. |
| After this answer | Queue follow-up | `when: after_answer` | A "N queued" badge; when the answer ends, your turn and its answer appear in the same reply. |

A **Keep going (+256)** button appears while a stream is running, sending a bounded context-extension (`as: "context", extend_tokens: 256`).

The app core (`claude-rust/core/src/chat.rs`, `chat.inject` with `options`) allow-lists `as` (`user_turn`/`context`), `when` (`now`/`boundary`/`after_answer`), and integer `extendTokens` (`0..=8192`) before anything
is sent, turns a `nexus_follow_up` line into a `follow-up` window event (position capped) and reports
`followUpsDropped` on `done`. The window (`claude-ui/src/lib/chat.ts`) splits the reply at the runtime's character
position, also when that position falls inside a piece of text that has not arrived yet; in restart mode it splits at
the next text. Follow-ups the answer never reached are listed in a notice ("Follow-up not sent") with the first
message's text, so it can be sent again. At most 8 follow-ups wait per reply. While a follow-up is queued on a native
stream, **Undo queued follow-up** dequeues the newest waiting follow-up (`undo: "dequeued"`) and restores its text into
the composer without rolling back already-emitted tokens.

Late tool result (`MPX-8`): the model answers with a tool call, the client runs the tool and queues the result:

```bash
curl http://127.0.0.1:11436/v1/nexus/sessions/<id>/inject -H 'Content-Type: application/json' \
  -d '{"content":"{\"city\": \"Paris\", \"temp_c\": 21}","as":"tool_result","when":"after_answer"}'
# stream: <tool_call>{"name": "get_weather", ...}</tool_call>, then nexus_follow_up, then
# "The current temperature in Paris is 21 degrees Celsius."
```

Through the proxy, runtime models get it passed through; for Ollama (restart mode) the result is re-prompted as an
Ollama `tool` message after the answer so far.

Live parameter update (`MPX-9`): while the list is being written, end it after item 5 and ban a token:

```bash
curl http://127.0.0.1:11436/v1/nexus/sessions/<id>/params -H 'Content-Type: application/json' \
  -d '{"stop":["\n6."],"logit_bias":{"18":-100},"temperature":0.7}'
# 202 {"params":"queued","when":"now"}; fields: temperature, top_k, top_p, repetition_penalty (or
# repeat_penalty), stop ([] clears), logit_bias ({} clears), when ("now" | "boundary")
```

```rust
inj.set_params(LiveParams { stop_sequences: Some(vec!["\n6.".into()]), ..LiveParams::default() }, InjectWhen::Now)?;
```

Through the proxy the same body goes to `/api/nexus/sessions/<id>/params` for runtime models; Ollama-served (restart
mode) streams refuse it with `400 unsupported_in_restart_mode`. An update can be undone like an injection.

Hot session (`MPX-10`): keep the answer's KV, then resume it with the next turn:

```bash
curl http://127.0.0.1:11436/api/chat -H 'Content-Type: application/json' \
  -d '{"model":"qwen2.5-0.5b","stream":false,"nexus_linger_secs":120,
  "messages":[{"role":"user","content":"<long text> Which station logged the most rain?"}]}'
# ... "nexus_linger":{"id":"3f9c...","tokens":674,"expires_in_secs":120}
curl http://127.0.0.1:11436/api/chat -H 'Content-Type: application/json' \
  -d '{"model":"qwen2.5-0.5b","stream":false,"nexus_resume":"3f9c...",
  "messages":[{"role":"user","content":"<long text> ..."},{"role":"assistant","content":"<answer>"},
              {"role":"user","content":"And which was the warmest?"}]}'
# ... "nexus_resumed_tokens":674   (time to first token 0.55 s instead of 14 s on Qwen 2.5 0.5B, same answer)
```

```rust
inj.set_linger_secs(120)?;            // request 1
let (id, kept) = inj.linger_report().unwrap();
inj2.set_resume(&id)?;                // request 2
```

Both fields work on the OpenAI and Ollama chat routes and `/api/generate`, streamed or not, and through the proxy
for runtime models.

Rewind (`MPX-11`): edit the question while it is being answered. The stream's first line carries
`nexus_rewind_url` and `nexus_branch_url`:

```bash
curl http://127.0.0.1:11436/v1/nexus/sessions/<id>/rewind -H 'Content-Type: application/json' \
  -d '{"messages":[
  {"role":"user","content":"<long text> Which station was the warmest?"}]}'
# 202 {"rewind":"queued","prompt_tokens":648}
# stream: {"nexus_rollback":{"tokens":0,...}} then the new answer; final frame "nexus_rewinds":1
```

Branch: try an addition without disturbing the running answer:

```bash
curl http://127.0.0.1:11436/v1/nexus/sessions/<id>/branch -H 'Content-Type: application/json' \
  -d '{"content":"Answer in French.","as":"user_turn"}'
# 200 {"response":"...","done":true,"done_reason":"stop","nexus_branch":{"from_tokens":653,"resumed_tokens":653}}
```

```rust
inj.rewind(&engine.chat_prompt_token_ids(&edited)?)?;   // MPX-11 rewind
let rx = inj.request_branch()?;                         // MPX-11 branch point
let point = rx.recv()?.expect("model can branch");     // { id, tokens, params }
```

Through the proxy, use `/api/nexus/sessions/<id>/rewind` and `/branch` (runtime models only).

Several authors and a context feed (`MPX-12`). The stream's first line carries `nexus_authors_url`:

```bash
curl http://127.0.0.1:11436/v1/nexus/sessions/<id>/authors -H 'Content-Type: application/json' \
  -d '{"label":"Ana"}'
# 201 {"author_id":"9be1...","label":"Ana","feed":false,"inject_url":"/v1/nexus/authors/9be1.../inject"}
curl http://127.0.0.1:11436/v1/nexus/sessions/<id>/authors -H 'Content-Type: application/json' \
  -d '{"label":"notes","feed":true}'
# Ana (given only her id) asks a question for after the answer:
curl http://127.0.0.1:11436/v1/nexus/authors/9be1.../inject -H 'Content-Type: application/json' \
  -d '{"content":"What is the capital of France? Answer in one word.","when":"after_answer"}'
# 202 {"queued_tokens":25,"when":"after_answer","author":"Ana","as":"user_turn"}
# The feed adds context while the model writes:
curl http://127.0.0.1:11436/v1/nexus/authors/<feed id>/inject -H 'Content-Type: application/json' \
  -d '{"content":"The reader only needs the numbers up to ten."}'
# Revoke Ana:
curl -X DELETE http://127.0.0.1:11436/v1/nexus/sessions/<id>/authors/9be1...    # 204
```

Through the proxy the same routes are under `/api/nexus/sessions/<id>/authors` and `/api/nexus/authors/<id>/inject`,
for runtime and Ollama-served streams.

Context compaction (`MPX-13`), on any chat or generate route of the runtime, or through the proxy for runtime models:

```bash
curl -N http://127.0.0.1:11436/api/generate -H 'Content-Type: application/json' \
  -d '{"model":"qwen2.5-0.5b","stream":true,
  "prompt":"<a long text>","options":{"num_predict":4000},
  "nexus_compact":{"keep_head":256,"keep_tail":8192}}'
# ... {"nexus_compacted":{"tokens":<answer tokens so far>,"dropped":<n>,"kept":8448,"lossy":true}, ...}
# last line: {"done":true, ..., "nexus_compactions":[{"tokens":...,"dropped":...,"kept":8448,"recomputed":...}]}
```

```rust
inj.set_compaction(256, 8192)?;                 // MPX-13, before the request starts
let r = engine.generate_ids_injectable(ids, &params, &inj, |_, _| true)?;
for (at, c) in inj.compactions() { /* at = answer tokens so far, c.dropped / c.kept */ }
```

Think longer (`MPX-7`), on any chat or generate route of the runtime, or through the proxy for runtime models:

```bash
curl -N http://127.0.0.1:11436/api/chat -H 'Content-Type: application/json' \
  -d '{"model":"qwen3-0.6b","stream":true,
  "nexus_min_think_tokens":1024,"options":{"num_predict":2048},
  "messages":[{"role":"user","content":"How many r are in strawberry?"}]}'
# ... <think> ... \nWait, ... </think> answer; last line: {"done":true, ..., "nexus_think":{"tokens":1031,"cues":2}}
```

Thinking cap (`BML-11`), same routes; here the model must answer after at most 256 thinking tokens:

```bash
curl -N http://127.0.0.1:11436/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model":"qwen3-0.6b","stream":true,
  "nexus_max_think_tokens":256,"max_tokens":1024,
  "messages":[{"role":"user","content":"How many minutes from 9:40 to 13:15?"}]}'
# final chunk: "nexus_think":{"tokens":256,"cues":0,"capped":1}
```

The same for a client that speaks Anthropic's Messages API and sends a fixed thinking budget. The route is off until it
is enabled (`POST /v1/nexus/dialects`, with the management token when the runtime has one; see
[nexus-runtime](nexus-runtime.md)):

```bash
curl http://127.0.0.1:11436/v1/messages -H 'Content-Type: application/json' \
  -d '{"model":"qwen3-0.6b","max_tokens":1024,
  "thinking":{"type":"enabled","budget_tokens":256},
  "messages":[{"role":"user","content":"How many minutes from 9:40 to 13:15?"}]}'
# "nexus_think":{"tokens":256,"cues":0,"capped":1} in a reply that is not streamed; absent when nothing could be capped
```

This budget is a wish, not a demand: a model without a thinking block answers as if the field were not there. The other
type, `"adaptive"`, names no budget and so sets no cap. When the reply limit is not the client's own, at most three
quarters of the reply go to thinking, so an answer still fits. That is the case when the runtime lowers the limit
(`NEXUS_RUNTIME_CLAMP_MAX_TOKENS=1`): a client that asks for 32,000 tokens with a budget of 31,999 and gets 4,096 has its
thinking closed after 3,072. It is also the case when a request names no limit at all.

A gateway in front of the runtime sends the same wish as a header on `/v1/chat/completions` and `/api/chat`. The
[9router gateway](router9.md) does this for its Claude-style, Gemini and OpenAI-style clients:

```bash
curl http://127.0.0.1:11436/api/chat -H 'Content-Type: application/json' \
  -H 'x-nexus-think-budget: 256' -d '{"model":"qwen3-0.6b","stream":false,
  "options":{"num_predict":1024},
  "messages":[{"role":"user","content":"How many minutes from 9:40 to 13:15?"}]}'
# "nexus_think":{"tokens":256,"cues":0,"capped":1}
```

`nexus_max_think_tokens` in the body counts before the header.

**Keep-alives.** While no token is ready (a long prompt is read, or a tool call is written, which is sent in one piece),
the SSE routes send something every 15 s, so clients, proxies and tunnels do not close the connection. Cloudflare, for
example, gives up after 125 s without data from the server
([connection limits](https://developers.cloudflare.com/fundamentals/reference/connection-limits/), read 2026-12-22):

| Route | Keep-alive |
|---|---|
| `/v1/chat/completions` | an SSE comment |
| `/v1/messages` | an SSE comment and Anthropic's `ping` event |
| `/v1/responses` | an SSE comment |
| router9, all its SSE routes except Gemini's | the same kinds, every `heartbeat_s` seconds (default 5) |
| `/api/chat`, `/api/generate` | none: the Ollama format is one JSON object per line and has no comment. Behind a tunnel use an SSE route for long prompts |

Until 2026-12-22 the two dialect routes (`/v1/messages`, `/v1/responses`) had this code but never sent a keep-alive:
the timer counted from the last bytes read from the inner stream, whose own comments restarted it every time.

```rust
let inj = engine.new_injector();
inj.set_min_think_tokens(1024)?;
let r = engine.generate_chat_injectable(&messages, &params, &inj, |_, _| true)?;
let (thinking_tokens, cues) = inj.think_report().unwrap();
```

## 5. Dependencies

No new dependencies. Uses the existing `axum`, `serde`, `serde_json` and `getrandom` of `nexus-runtime`.

## 6. Limitations and known risks

- A follow-up is attached only when the answer ends on the model's stop token. If the answer is cut by `max_tokens`,
  a stop string or a cancel, the follow-up is reported as dropped; send it as a new request (or raise the budget with
  `extend_tokens` first).
- A follow-up must be queued while the stream is open; once the stream has ended its id answers 404. To continue
  later without re-prefilling, use a hot session (`MPX-10`).
- Carrying the answer stops restarts, but how well a model folds the update into the rest of its answer depends on
  the model: in the 2026-12-02 run the three small models (0.27B to 0.5B) continued without restarting but obeyed
  "write END after 12" by writing END at once. Larger models are expected to do better; this is not yet measured.
  The wording lives in one place (`context_update_text`).
- The carried copy costs context positions (once per update); a very long answer carries only its last 4096 tokens
  minus the turn.
- Desktop: queued follow-ups can be dequeued via **Undo queued follow-up** on native streams (`undo: "dequeued"`); restart-mode Ollama streams do not support `when: "boundary"` (`400 unsupported_in_restart_mode`) or undo rollback. The "Context update:" label is the window's; the history the next request sends contains that labelled turn.
- Think longer only helps when the model would otherwise stop thinking early. Qwen3-0.6B already thinks for 500 to
  1000+ tokens on short arithmetic, so a 256-token budget never triggered there (2026-12-05 probe). Leave room: with a
  long budget, `max_tokens` must cover the thinking plus the answer, or the answer is cut. The cue is English.
  Ollama-served models are refused (no budget forcing there).
- Measured 2026-12-05 on Qwen3-0.6B Q8_0 (six short counting questions, greedy): the thinking grew to the budget
  every time it ended early (about 320 tokens without a budget, 532 to 786 with 512, 1017 to 1123 with 1024, using 1
  to 16 cues), and the text before the first cue matched the unbudgeted run exactly. Accuracy did not change: 3 of 6
  right at 0, 512 and 1024. The same wrong answers came back after longer thinking. Larger reasoning models are
  where the s1 paper saw gains; not measured here yet.
- A thinking cap bounds the thinking block, not the reasoning. Measured 2026-12-22 on Qwen3-0.6B Q8_0 (one question
  about a train trip, greedy, `max_tokens` 768): without a cap the model was still thinking at 768 tokens and gave no
  answer; with a cap of 383 it closed the block there and wrote a short answer; with a cap of 16 it closed the block at
  16 and went on reasoning in the answer itself, about 2,000 characters. So choose the cap well above a few dozen
  tokens and leave room for the answer; `max_tokens` stays the only bound on the whole reply. Whether a cap changes how
  many answers are right is a LiveCodeBench question (`nexus_lcb.py gen --max-think-tokens`), not measured here yet.
- `/api/generate` takes a raw prompt without a chat template, and a typed `<think>` stays text, so many models open no
  thinking block there. The field is accepted, `nexus_think` then says `"tokens":0,"capped":0`.
- A request with a cap or a budget runs without speculative drafts, also when `NEXUS_SPECULATIVE` is set.
- While a model is still being loaded, no route has sent its response headers yet, so there is nothing to keep alive.
  Load a very large model before the first request of a client behind a tunnel.
- Two tool results injected one after the other become two tool turns, while the template would group adjacent
  results in one turn; send several results as one injection when order matters. In restart mode Ollama's parsed
  `tool_calls` of the answer so far are not carried, only its text.
- A hot session helps only when the next prompt starts with the same tokens: the client must send the earlier
  answer back unchanged. Re-encoding the answer can split a few tokens differently; reuse then stops there (on Qwen
  2.5 674 of 697 tokens were reused; on the synthetic test model fewer). Lingering holds KV memory while idle (up to
  the token budget); keep `nexus_linger_secs` short. An id resumes once; the resumed request can linger again.
- A live stop string only checks text from the switch on: text already sent is not searched again. A logit bias
  needs token ids, which depend on the model's vocabulary (read them from `/api/tokenize` or the tokenizer). An
  update that leaves greedy decoding ends speculative drafting for the rest of the answer, so it may decode slower.
- Tool-enabled streams buffer the whole turn: follow-ups are listed in `nexus_injections_applied` but there is no
  in-stream `nexus_follow_up` line.
- Rewind restarts the answer; the client must drop what it received when `nexus_rollback` says `tokens: 0`. Only
  the shared start of the prompt is kept: editing the first message keeps almost nothing. Earlier injections of the
  rewound answer are dropped, not re-applied. Recurrent and hybrid models, session adapters and picture prompts
  cannot rewind or branch.
- A branch waits for the stream's next step and runs to its own end before the route answers (no streaming of the
  branch yet); it uses the stream's sampling settings. A branch that cannot start within 30 s, or a stream that
  ends first, is refused. The branch shares the model with the running stream, so both slow down while it runs.
- Authors' turns are labelled with text (`[Ana] ...`), not with a separate role: the model sees one user writing on
  behalf of several people, and how well it keeps them apart depends on the model. Authors cannot use models whose
  chat format has no user-turn injection (raw text is refused, so they fail closed). Stream notices
  (`nexus_injections_applied`) do not name the author; the author's label is in the text and in the inject answer.
  The rate limits are fixed (5 per 10 s, 64 KiB); a revoked author's already queued turns stay queued (the owner can
  undo them). Authors live in the process that issued them: a proxy author id works only through the proxy, a
  runtime author id only on the runtime.
- Compaction is lossy: the model no longer sees the middle and may repeat itself or lose track of what was dropped.
  It keeps the start and the end only (no summary). Every compaction recomputes `keep_tail` tokens, which takes time
  on a CPU. It is not done for recurrent or hybrid models, adapters or pictures (the answer then ends at the window
  as before). The real-model check compacted by hand on a 655-token chat; a full 32k window was not filled on the
  4-core cloud machine (too slow).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `400 "after_answer" needs "as": "user_turn" or "context"` | Raw text cannot wait for the answer; use a turn. |
| `400 extend_tokens must be 0..=8192` | Ask for at most 8192 per injection; inject again for more. |
| `nexus_follow_ups_dropped` > 0 | The answer did not end on its stop token (length, stop string, cancel). Raise `max_tokens` or add `extend_tokens`. |
| `400 this model's chat format has no user-turn injection` | The template has no markers; only `"as": "text"` works there. |
| `404 session_not_found` | The stream already ended, or the id is wrong. |
| Rewind `400 ... recurrent state` or branch `400 ... cannot branch` | The model is SSM/hybrid, uses an adapter or has pictures; send a new request instead. |
| Branch `400 the stream ended before it could branch` | The answer finished (or 30 s passed) before the next step; branch earlier, or start a new request with `nexus_resume`. |
| Author inject `429 rate_limited` | Over 5 injections or 64 KiB in 10 s; wait `Retry-After` seconds or merge chunks. |
| Author inject `404` | Revoked, ended stream or wrong id (the answers are the same on purpose). |
| Author inject `400 ... no user-turn injection` | The model has no chat template; authors cannot add raw text. |
| `400 nexus_compact: keep_tail must be at least 32 ...` | Use a tail of at least 32 tokens and keep head + tail within half the window. |
| The answer still ends with `length` at the window | The model cannot compact (recurrent, adapter, pictures), or 32 compactions were used. |

## 8. Test evidence

- Fixtures: `crates/nexus-runtime/tests/mpx_follow_up.rs` (follow-up equals the two-turn prompt on the session API,
  the serial path and the batching scheduler with recompute preemption; length end not continued; extension equals a
  larger budget; bounds and undo), `tests/mpi_inject_http.rs::inject_route_takes_when_and_extend_tokens`.
- Real models: `tests/mpx_real.rs` with `NEXUS_REAL_INJECT_MODELS`.
- Runs: [real models](../../HistoryTest/runs/2026-12-02_065124Z_runtime-mpx-real_450ad13/RUN.md),
  [runtime fixtures and regression, 923 passed](../../HistoryTest/runs/2026-12-02_065201Z_runtime-mpx_450ad13/RUN.md),
  [proxy, 70 passed](../../HistoryTest/runs/2026-12-02_065457Z_proxy-mpx_a6d4acf/RUN.md).
- `MPX-5` & `MPX-6` Windows PC runs (2026-12-03):
  [runtime fixtures 10/10](../../HistoryTest/runs/2026-12-03_091116Z_runtime-mpx_05d9bff/RUN.md),
  [real PC models `llama3.2:1b` (`waited=7`, newline) & `qwen2.5:3b` (`waited=18`, sentence period)](../../HistoryTest/runs/2026-12-03_091119Z_runtime-mpx-real_05d9bff/RUN.md),
  [proxy 68 passed](../../HistoryTest/runs/2026-12-03_091527Z_proxy-mpx_05d9bff/RUN.md),
  [app core 174 passed](../../HistoryTest/runs/2026-12-03_091543Z_claude-rust-mpx_05d9bff/RUN.md),
  [claude-ui 243/244 pass](../../HistoryTest/runs/2026-12-03_091547Z_claude-ui-mpx_05d9bff/RUN.md),
  [full 4-tier E2E 234/234 pass](../../HistoryTest/runs/2026-12-03_091557Z_e2e_05d9bff/RUN.md),
  [desktop PC click-through 37/37 pass (`llama3.2-1b`, real app core + proxy + native runtime: follow-up, context, undo-queued, sentence-end boundary, Keep going)](../../HistoryTest/runs/2026-12-03_223410Z_claude-ui-mpx-click_9020dba/RUN.md)
  ([earlier 36/37 try before raising `waitText` prefill timeout to 180s](../../HistoryTest/runs/2026-12-03_222636Z_claude-ui-mpx-click_9020dba/RUN.md)).
- Thinking cap (`BML-11`): `mpx_think.rs` (`thinking_cap_is_validated_and_refused_without_a_thinking_block`,
  `thinking_cap_over_http_is_refused_cleanly`, `anthropic_thinking_budget_does_not_break_other_models`; with
  `NEXUS_REAL_THINK_MODEL` also `thinking_cap_on_a_real_reasoning_model` and
  `thinking_cap_over_http_on_a_real_reasoning_model`), `dialects.rs` `bml11_thinking_budget_is_read_and_checked`,
  `server.rs` `bml11_dialect_think_tests`, `unx_routes.rs` `bml11_dialect_keepalive_tests`, proxy
  `think_budget_is_checked_and_refused_for_ollama`. Runs:
  [cap on Anthropic requests, keep-alives before and after the fix](../../HistoryTest/runs/2026-12-22_152326Z_runtime-bml_f511157/RUN.md),
  [budget header of a gateway](../../HistoryTest/runs/2026-12-22_164636Z_runtime-bml_b1e524c/RUN.md),
  [two earlier runs with the failures that led to fixes](../../HistoryTest/runs/2026-12-22_152326Z_runtime-bml_d2c5720/RUN.md).
- Think longer (`MPX-7`): `crates/nexus-runtime/tests/mpx_think.rs` (refusal without a thinking block, caps,
  serial and batched fail closed; real model with `NEXUS_REAL_THINK_MODEL`), proxy
  `think_budget_is_checked_and_refused_for_ollama`. Runs: [Qwen3-0.6B, budgets 0/512/1024](../../HistoryTest/runs/2026-12-05_144101Z_runtime-mpx-think-real_a2d6c5a/RUN.md),
  [runtime 892 lib + 17 mpx/mpi passed](../../HistoryTest/runs/2026-12-05_151654Z_runtime-mpx-think_a2d6c5a/RUN.md), [proxy 66 passed](../../HistoryTest/runs/2026-12-05_151848Z_proxy-mpx-think_a2d6c5a/RUN.md).
- Late tool result (`MPX-8`): tokenizer test `tool_result_injection_is_the_templates_own_tool_turn`,
  `tests/mpi_inject_http.rs`, `tests/mpx_tool_result.rs` (real model with `NEXUS_REAL_TOOL_MODEL`), proxy
  `restart_tool_result_becomes_a_tool_message`. Runs: [Qwen 2.5 0.5B tool call then result, exact](../../HistoryTest/runs/2026-12-05_200449Z_runtime-mpx-tool-real_578b325/RUN.md),
  [integration + tokenizer](../../HistoryTest/runs/2026-12-05_200808Z_runtime-mpx-tool_578b325/RUN.md), [library 902/904, the 2 failures exist on main without this change](../../HistoryTest/runs/2026-12-05_200506Z_runtime-mpx-tool_578b325/RUN.md),
  [proxy](../../HistoryTest/runs/2026-12-05_200533Z_proxy-mpx-tool_578b325/RUN.md).
- Live parameter update (`MPX-9`): `crates/nexus-runtime/tests/mpx_live_params.rs` (8 fixture tests: switch
  equality on the session API, serial path and batching scheduler with 5 preemptions and 4 replays, drafting
  session, stop string, banned token, undo, refusals), `mpi_inject_http.rs` `params_route_validates_and_takes_live_updates`,
  proxy `params_are_relayed_for_native_streams_only`, real model `tests/mpx_live_params_real.rs`
  (`NEXUS_REAL_PARAMS_MODEL`). Runs: [Qwen 2.5 0.5B: stop after item 5, warm switch exact, banned "3" skipped to 4](../../HistoryTest/runs/2026-12-05_202755Z_runtime-mpx-params-real_e6545e3/RUN.md)
  ([an earlier try skipped because the model variable was not exported; marked invalid](../../HistoryTest/runs/2026-12-05_202722Z_runtime-mpx-params-real_e6545e3/RUN.md)),
  [integration 33 passed](../../HistoryTest/runs/2026-12-05_202723Z_runtime-mpx-params_e6545e3/RUN.md),
  [library 903/904, the failure exists on main without this change](../../HistoryTest/runs/2026-12-05_202829Z_runtime-mpx-params-lib_e6545e3/RUN.md),
  [proxy 67 passed](../../HistoryTest/runs/2026-12-05_202825Z_proxy-mpx-params_e6545e3/RUN.md).
- Hot session (`MPX-10`): `crates/nexus-runtime/tests/mpx_linger.rs` (session API equality, serial chat, batching
  scheduler with preemption, single use, unknown and malformed ids, drop on gate change), `linger.rs` unit tests,
  `mpi_inject_http.rs` `chat_lingers_and_the_next_turn_resumes`, proxy `linger_fields_are_checked_and_refused_for_ollama`,
  real model `tests/mpx_linger_real.rs` (`NEXUS_REAL_LINGER_MODEL`). Runs: [Qwen 2.5 0.5B: 674 of 697 tokens reused, first token 0.56 s vs 13.9 s, same answer](../../HistoryTest/runs/2026-12-05_204840Z_runtime-mpx-linger-real_a280f4d/RUN.md),
  [integration 38 passed](../../HistoryTest/runs/2026-12-05_204918Z_runtime-mpx-linger_a280f4d/RUN.md),
  [library 917/918, the failure is a known flaky test on main](../../HistoryTest/runs/2026-12-05_204941Z_runtime-mpx-linger-lib_a280f4d/RUN.md),
  [proxy 68 passed](../../HistoryTest/runs/2026-12-05_205120Z_proxy-mpx-linger_a280f4d/RUN.md).
- Rewind and branch (`MPX-11`): `crates/nexus-runtime/tests/mpx_rewind_branch.rs` (session rewind keeps the shared
  prefix and equals a fresh run; serial rewind with client roll-back; batched rewinds under preemption; branch on the
  serial and batched paths leaves the answer unchanged and equals a separate run; misuse refused),
  `mpi_inject_http.rs` `rewind_and_branch_routes`, proxy `rewind_and_branch_are_relayed_for_native_streams`, real
  model `tests/mpx_rewind_branch_real.rs` (`NEXUS_REAL_REWIND_MODEL`). Runs: [real Qwen 2.5 0.5B: rewind kept 633 of 648 tokens, first new token 0.31 s vs 9.4 s, same answer; branch reused 653 of 653](../../HistoryTest/runs/2026-12-05_211108Z_runtime-mpx-rewind-real_4c2ff94/RUN.md), [integration 44 passed](../../HistoryTest/runs/2026-12-05_211227Z_runtime-mpx-rewind_4c2ff94/RUN.md), [library 917/918, the failure is a known flaky test on main](../../HistoryTest/runs/2026-12-05_211258Z_runtime-mpx-rewind-lib_4c2ff94/RUN.md), [proxy 69 passed](../../HistoryTest/runs/2026-12-05_211254Z_proxy-mpx-rewind_4c2ff94/RUN.md).
- Several authors and feeds (`MPX-12`): `crates/nexus-runtime/src/authors.rs` unit tests, `mpi_inject_http.rs`
  `authors_and_feeds_are_revocable_rate_limited_sub_capabilities`, proxy `authors_inject_labelled_turns_and_are_revocable`
  and `routes::authors` unit test, real model `tests/mpx_authors_real.rs` (`NEXUS_REAL_AUTHORS_MODEL`). Runs: [real Qwen 2.5 0.5B over HTTP: feed's note obeyed (list stopped at ten), Ana's queued question answered "Paris"](../../HistoryTest/runs/2026-12-05_212721Z_runtime-mpx-authors-real_63c4a04/RUN.md), [integration 45 passed](../../HistoryTest/runs/2026-12-05_212730Z_runtime-mpx-authors_63c4a04/RUN.md), [library 920 passed](../../HistoryTest/runs/2026-12-05_212802Z_runtime-mpx-authors-lib_63c4a04/RUN.md), [proxy 71 passed](../../HistoryTest/runs/2026-12-05_212757Z_proxy-mpx-authors_63c4a04/RUN.md).
- Context compaction (`MPX-13`): `crates/nexus-runtime/tests/mpx_compact.rs` (past the window to `max_tokens`;
  before the first compaction equal to the plain run; after it equal to a fresh run on the compacted context; serial and
  batched with preemption give the same tokens, streamed and returned), `mpi_inject_http.rs`
  `compaction_is_requested_checked_and_reported`, proxy `compact_field_is_checked_and_refused_for_ollama`, real model
  `tests/mpx_compact_real.rs` (`NEXUS_REAL_COMPACT_MODEL`). Runs: [real Qwen 2.5 0.5B: answer goes on after a hand-made compaction (483 tokens dropped) and equals a fresh run on the compacted context](../../HistoryTest/runs/2026-12-05_214558Z_runtime-mpx-compact-real_e1ad583/RUN.md), [integration 49 passed](../../HistoryTest/runs/2026-12-05_214620Z_runtime-mpx-compact_e1ad583/RUN.md), [library 920 passed](../../HistoryTest/runs/2026-12-05_214704Z_runtime-mpx-compact-lib_e1ad583/RUN.md), [proxy 72 passed](../../HistoryTest/runs/2026-12-05_214659Z_proxy-mpx-compact_e1ad583/RUN.md).
