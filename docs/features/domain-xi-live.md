# Fourth mode Domain XI on the live path

## Overview

Domain XI rows that existed as library code and are now reached by the running runtime. Every
switch is off by default: without it the runtime behaves as before.

| Row | What it does | Switch |
|---|---|---|
| CAP-434 | Adds one line with the operating system, shell, path separator, time zone, locale and local time to chat requests | `NEXUS_ENV_CONTEXT=1` |

## How it works

`/v1/chat/completions` and `/api/chat` add the line as a system message after the caller's own
system prompt. A request with `"nexus_auto_context": false` gets nothing. On Unix the UTC offset
comes from the operating system. Elsewhere the line says UTC.

## Measured

CAP-434, Qwen2.5-0.5B-Instruct (q8_0) on the cloud CPU, temperature 0, one run of
`scripts/real/measure_env_context.py`
([run](../../HistoryTest/runs/2026-12-26_222413Z_runtime_714cff6/RUN.md)):

| | Switch off | Switch on |
|---|---|---|
| Right answers, 12 questions about the computer | 2 | 10 |
| Right answers, 10 unrelated questions | 10 | 10 |
| Prompt tokens per request | about 38 | about 112 |

With the switch on it still got the date's year wrong once and the path separator wrong (right
without the line), and it added a disclaimer to "Which planet do we live on?".
This is one small model and a small question set, so it shows a direction, not a rate.

## How it is secure

- Off by default (NIST SP 800-53 CM-7, least functionality).
- Every value is matched against an allow-list or bounded (CWE-20, CWE-117). The workspace path is
  never sent, only a short hash of it (CWE-200).
- The line tells the model which computer it runs on. It goes only to the model this server runs.

## How to use it

```sh
NEXUS_ENV_CONTEXT=1 nexus-runtime serve --models-dir ./models
```

## Dependencies

No new crate. `libc` (already pinned in `nexus-runtime`) is used for the local UTC offset.

## Limitations and known risks

- A small model can still misread the line.
- Unrelated answers can change, because the prompt changes.

## Troubleshooting

No time or computer facts in answers: check that the variable is exactly `1` and that the request
does not send `nexus_auto_context: false`.
