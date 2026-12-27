# Several answers to one prompt (`/v1/nexus/alternatives`)

Row `RTM-13` of the [runtime methods plan](../roadmap/RUNTIME-METHODS-PLAN.md). Built 2026-12-26; the row stays partial, because three answers cost 3.1 times one and its goal is below 1.5.

## 1. Overview

One request gives up to eight different answers to the same prompt. Use it when a second try is worth having: pick the
program that passes the tests, vote on a short answer, or show a person a choice. Asking the same thing in separate
requests reads the prompt again each time and writes the answers one after another.

## 2. How it works

- The prompt is read once. Every answer then starts from that state (`GenSession::fork_with_seed`), with its own seed.
- The answers are written together: each step is one batched pass (`superposed_drafts::run_alternatives`). An answer that
  ends leaves the batch.
- Answer `i` is **the same text** as a single request with the seed `seed + i`. Tests check this for greedy and sampled
  runs. So the answers are as good as separate ones; only time changes.
- Models or settings that cannot be batched are run one after another from the shared state. The reply says which way was
  taken (`batched`).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Unknown or wrong fields | Unknown fields are refused; every number has a range; `seeds` cannot be mixed with `k` or `seed` | CWE-20, OWASP ASVS V5, NIST SI-10 |
| One request takes all memory or time | At most 8 answers; the token limit of the chat routes applies to each; the work stops at the next token when the client hangs up; background work waits as it does for chat | CWE-400, CWE-770, NIST SC-5 |
| Content that the gates forbid | Every message, and every answer, passes the same content gate as on the chat routes | NIST AC-4 |
| A web page or another computer calls the route | The request check in front of every runtime route: only this computer, and the management token when one is set | CWE-352, CWE-306, NIST AC-3 |
| Secrets in logs | Prompts and answers are not logged | CWE-532 |

## 4. How to use it

```bash
curl -s localhost:11436/v1/nexus/alternatives -H 'content-type: application/json' -d '{
  "model": "qwen2.5-coder-1.5b-instruct-q8_0",
  "messages": [{"role": "user", "content": "Write a Python function that reverses a string."}],
  "k": 3, "seed": 1, "temperature": 0.7, "max_tokens": 200}'
```

| Field | Type | Default | Allowed |
|---|---|---|---|
| `model` | string | required | a model the server lists |
| `messages` | list | required | at least one message |
| `k` | integer | 3 | 1 to 8 |
| `seed` | integer | 42 | first seed; the others follow it |
| `seeds` | list of integers | none | 1 to 8 exact seeds, instead of `k` and `seed` |
| `max_tokens` | integer | 512 | as on the chat routes |
| `temperature`, `top_p`, `top_k` | number | 0.7, model, model | as on the chat routes |

The reply holds `answers` (`seed`, `text`, `tokens`, `finish_reason`), `batched`, `prompt_tokens`, `prefill_ms` and
`decode_ms`. The LiveCodeBench harness uses the route with
[`--alternatives`](../commands/nexus-lcb.md).

## 5. Measured

Cloud, 4 vCPU, 2026-12-26 ([run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)).

- **Quality.** Qwen2.5-Coder-1.5B Q8_0, 20 easy LiveCodeBench v6 problems, temperature 0.7, three answers each: one answer
  solves 25% (95% interval 11 to 47), the best of three 35% (18 to 57). The set is small, so read this as a direction.
- **Cost.** Qwen2.5-0.5B Q4_K_M, time per step against one answer: three answers 3.07 to 3.19 times, five answers 3.67
  to 3.74 times. So on this machine three answers save only the repeated reading of the prompt; five are 1.36 times
  cheaper than five separate ones. The goal of the plan, three answers for less than 1.5 times the cost of one, is **not**
  met on a cloud CPU, where computing and not memory is the limit.

## 6. Dependencies

None added (axum, serde and tokio were in use).

## 7. Limitations and known risks

- Every answer keeps its own KV cache for the tokens it writes.
- No streaming, tools or `response_format` on this route.
- At temperature 0 all answers are the same.

## 8. Troubleshooting

| What you see | Reason and fix |
|---|---|
| `400` with `seeds` | `k` or `seed` was given too, the list is empty, or it has more than 8 entries |
| `batched: false` | the model has recurrent layers or another part that cannot be batched; the answers are still correct |
| All answers are equal | `temperature` is 0, or the model is very sure; raise it |

## 9. Test evidence

`crates/nexus-runtime/tests/runtime_leftovers.rs`, `tests/sweep_routes_http.rs`
(`alternatives_and_carried_state_over_http`), [run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md).
