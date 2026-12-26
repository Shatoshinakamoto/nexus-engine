# Draft-model speculative decoding (`UNX-RUN-15`, NXLLM `N3`)

## Overview

A **draft model** is a second model with the same tokenizer that guesses the next few tokens; the loaded
(**target**) model then checks all of them in one pass and keeps the ones it agrees with. Because every kept token
is one the target would have chosen anyway, answers are **exactly** the same as plain greedy decoding. When the draft
guesses well, the target needs fewer passes per answer.

This closes the `draft-model` role of page-09 row `UNX-RUN-15`: a draft component is attached to a loaded model,
and detached again, **without reloading either model**, and it is refused when its vocabulary does not match
(the check that already existed in `crate::adapters::validate_draft_model`). The LoRA half of the row (adapters
applied in the decode loop and removed without a reload) is served by the native LoRA overlay (`NRT-9`,
`crate::lora_overlay`) and the adapter library routes (`/v1/nexus/adapters/library`).

## How it works

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    participant T as Target engine
    participant D as Draft engine
    C->>S: POST /v1/nexus/adapters/draft {model, draft}
    S->>T: set_draft_model(Some(D)) (vocabulary + attention-only checks)
    C->>S: chat, temperature 0
    loop each decode step
        T->>D: history so far
        D-->>T: up to k greedy draft tokens (D's own KV, cut back afterwards)
        T->>T: verify sampled token + drafts in one forward chain
        T-->>C: accepted tokens (identical to plain greedy)
    end
```

- `NexusEngine::set_draft_model(Option<Arc<NexusEngine>>)` swaps the attached draft (engine field `draft_model`).
- `GenSession` keeps a `DraftRun` per session: the draft's own `InferenceState`, the token ids its KV holds, and the
  round length `k`. Each round it keeps only the part of its KV that still matches the session history, catches up
  with `forward_batch` (chunks of `MAX_BATCH_ITEMS`), proposes up to `k` greedy tokens, then cuts its KV back to the
  history. The target verifies with the existing `complete_step` path (`verify_greedy_speculative_step`) and rolls
  back rejected drafts.
- Used only when speculation is lossless: temperature 0, no repetition penalty, an attention-only target, no
  pictures in the prompt, no JSON constraint or thinking-budget guard, and only on the serial session path
  (`SpecOptions::from_env_or_saved`). The batching scheduler (`SpecOptions::off`) never uses it. `k` is `NEXUS_SPEC_DRAFT`
  when `NEXUS_SPECULATIVE` is set, else 4 (`DRAFT_MODEL_DEFAULT_K`), capped at `MAX_EARLY_EXIT_DRAFT`.
- AR-10 auto-off also applies: when drafts keep failing, the session stops drafting.
- Counters `(rounds, proposed, accepted)` per target engine: `NexusEngine::draft_stats()`.

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| Unauthenticated callers attach models or read counters | Both routes sit under the management guard (`/v1/nexus/adapters/` prefix for POST, exact read path for GET) | CWE-306, NIST AC-3 |
| Path traversal through model names | Both names go through `validate_model_name` and the normal loader | CWE-22 |
| Draft ids outside the target vocabulary | Attach refused unless vocabularies are equal (`validate_draft_model`); ids are verified by the target before use | CWE-125, CWE-20 |
| Stale draft state after a rejection | Draft KV cut back to the history on every path, including errors; recurrent (SSM) drafts refused | CWE-664 |
| Self-drafts and chains (cycles, unbounded work) | `set_draft_model` refuses the engine itself and any draft that has its own draft | CWE-400, CWE-674 |
| A failing draft breaks answers | A draft error disables the draft for that session and decoding continues plainly | fail safe |
| Error detail leaks | Refusals carry reasons, never paths | CWE-209 |
| Unknown request fields | `deny_unknown_fields` on the request body | CWE-20 |

## How to use it

```bash
# Attach Qwen2.5-Coder-0.5B as the draft of Qwen2.5-0.5B (both loaded on demand, no reload afterwards).
curl -s -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"model":"qwen-0.5b","draft":"qwen-coder-0.5b"}' http://127.0.0.1:11434/v1/nexus/adapters/draft
# Counters since the target loaded.
curl -s -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" \
  'http://127.0.0.1:11434/v1/nexus/adapters/draft?model=qwen-0.5b'
# Detach.
curl -s -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"model":"qwen-0.5b","draft":null}' http://127.0.0.1:11434/v1/nexus/adapters/draft
```

| Field | Type | Required | Meaning |
|---|---|---|---|
| `model` | string (model name) | yes | the target |
| `draft` | string or `null` | no | the draft to attach; `null`/absent detaches |

Answers: `ok`, `model`, `draft`, `vocab_size`, `draft_stats_before`, `note` (POST); `model`, `attached`,
`draft_stats` (GET; 404 when the model is not loaded - the GET never loads one). Refusals: 422 with `error`.

## Dependencies

No new dependencies.

## Limitations and known risks

- A useful draft is **much smaller** than the target. On equal-size models (the cloud test) the draft costs about
  as much as it saves; the measured acceptance rate is the evidence, not the timing.
- The draft engine is held by the target while attached; the memory arbiter (`UNX-RUN-25`) charges it as its own
  model only if it was loaded through the server (which the route does). Unloading the draft by name does not
  detach it from the target; detach first.
- Greedy only. Sampled requests (temperature > 0) decode plainly; stochastic draft-verify (the Leviathan/Chen
  verifier in `speculative.rs`) is not wired to an external draft yet.
- Not used under the batching scheduler (`NEXUS_BATCHING=1`).

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `draft vocabulary N does not match the base vocabulary M` | Pick a draft with the same tokenizer (same family). |
| `the draft model has recurrent (SSM) layers` | Use an attention-only draft. |
| `chains are refused` | Detach the draft's own draft first. |
| Counters stay 0 | The request was sampled (temperature > 0), carried pictures, used `response_format`, or batching is on. |

## Test evidence

- Engine tests `crates/nexus-runtime/tests/draft_model_speculation.rs` (3/3: identical draft accepted 100% with the
  same tokens; ternary draft 5/72 accepted, still the same tokens; self-draft and chains refused).
- Live test `tests/real/production/live_draft_model.py` on Qwen2.5-0.5B-Instruct (target) and
  Qwen2.5-Coder-0.5B-Instruct (draft): 15/15, answers identical with and without the draft, 61/82 drafts accepted
  (74%). HistoryTest runs `HistoryTest/runs/2026-12-08_052700Z_unx-run15-draft_b2a36f7` (engine tests) and
  `HistoryTest/runs/2026-12-08_052500Z_unx-run15-draft-live_b2a36f7` (live).
