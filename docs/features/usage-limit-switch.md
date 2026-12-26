# Usage limit: switch and share the context, or stay (SHP-15)

Plan row SHP-15 in [SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md), built 2026-12-26. The idea is Sheprd's
(CREDITS.md); no code was copied. It builds on [durable turns](durable-turns.md).

## 1. Overview

A model provider can say "your quota is used up" in the middle of a run or a chat. That is not a broken run. NEXUS now
recognises this answer by its type, keeps your question as **not sent**, and gives you two choices:

- **Switch and share the context**: go on with another endpoint and model. It gets what was saved so far.
- **Stay**: send the same question again when the limit is over.

Nothing switches by itself.

## 2. How it works

```mermaid
flowchart LR
  Q[question] --> P[provider]
  P -->|402, 403 or 429 with a code of the list| H[held: not sent, usage limit]
  P -->|anything else| E[an ordinary error, as before]
  H -->|you: switch| N[other endpoint and model, saved context, question sent once]
  H -->|you: stay, later resend| P
```

- **What counts**: status 402, or status 402, 403 or 429 whose JSON says one of these codes exactly in `error.code`,
  `error.type`, `code` or `type`: `payment_required`, `insufficient_quota`, `usage_limit_reached`,
  `usage_limit_exceeded`, `quota_exceeded`, `billing_hard_limit_reached`, `billing_not_active`, `billing_error`,
  `insufficient_balance`, `insufficient_credits`. The text of the message is never searched. An ordinary rate limit
  ends by itself and is not a usage limit.
- **Runs of `nexus`**, by hand or scheduled: the run ends like one with a used-up budget. The session has every finished
  step, the journal holds the open question. Commands and tool calls that already ran are part of the saved context as
  text; they are not run again.
- **Background threads** (`nexus-develop runner`): the turn is held as not sent. Start the runner with the other
  endpoint and model, then send the turn again.
- **Chats in the desktop** (Chat and Develop): the answer with the limit shows the two choices. Switching sends your last
  message with the chat so far to the model you pick.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A provider's text stops a run or shows you a lie | Only status and exact codes of a closed list count; the provider's text is not shown | CWE-20, CWE-150, OWASP LLM01 |
| The key of one provider reaches another | `NEXUS_API_KEY` goes only to the session's own address (same scheme, host and port); another address gets no key unless you name a variable with `--key-env` | CWE-522, CWE-200 |
| Your context goes somewhere without your yes | No automatic switch and no preselected model; the desktop asks in a native dialog that names the new address; connections ask as before | NIST AC-3, AC-4, OWASP LLM06 |
| Something runs twice | Only a session whose held turns were all refused can switch; checked again under the session's lock; each held turn is decided once | CWE-694, CWE-367 |
| An agent switches for you | The desktop action refuses a model; a program started by a run with a budget is refused | NIST AC-6 |
| A huge or endless error page | At most 64 KiB are read | CWE-400 |

## 4. How to use it

```bash
nexus sessions held                        # shows "usage limit is reached (insufficient_quota)"
nexus sessions switch 0123456789abcdef --endpoint http://127.0.0.1:11436 --model qwen2.5-coder
export OTHER_KEY=...                       # the key of the other provider
nexus sessions switch 0123456789abcdef --endpoint https://api.example.com --model big --key-env OTHER_KEY
nexus sessions resend 0123456789abcdef     # stay: later, the same question to the same model
```

In the desktop: **Develop › Agents & swarm › Held for review** has "Switch and share the context with another model" on
such a run. In a chat the choice is under the answer.

## 5. Dependencies

None added.

## 6. Limitations and known risks

- Models that the Chat reaches **through the NEXUS proxy** are not typed yet: the proxy answers every upstream error with
  its own text and drops the code. Chats over a saved Connection and `nexus` runs with a provider's address are typed.
- A provider that uses other codes is treated as an ordinary error. Add its code to `CODES` in
  `claude-rust/core/src/usage_limit.rs` after checking its documentation.
- The new provider sees the whole saved context, with file contents and command output. The dialog says so.
- A limit inside a running stream of `nexus --live` ends that answer as an ordinary error.
- `nexus --resume ID --endpoint URL` without a held turn sends `NEXUS_API_KEY` to URL, as before: there you name the
  address and the key yourself.
- A run started in the desktop has no terminal: its questions are answered no.

## 7. Troubleshooting

| You see | Do |
|---|---|
| "this session does not wait for a usage limit" | Use `nexus sessions resend` or `drop` |
| "The environment variable ... is not set" | Set it in the same terminal, or for the desktop before you start the app |
| The new endpoint says 401 | It needs a key: name its variable with `--key-env` |
| "... is a background thread" | Start its runner with the other model, then `nexus sessions resend` |

## 8. Test evidence

`claude-rust/core/src/usage_limit.rs`, `turn_journal_tests.rs`, `claude-rust/core/tests/shp15_usage_limit.rs` (the real
program with two servers that count requests and keep the headers), `claude-ui/tests/usage-limit.test.ts`; run [`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md).
Windows is not tested yet (SHP-PC-E15).
