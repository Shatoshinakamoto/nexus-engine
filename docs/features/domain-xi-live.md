# Fourth mode Domain XI on the live path

## Overview

Domain XI rows that existed as library code and are now reached by the running runtime. Every
switch is off by default: without it the runtime behaves as before.

| Row | What it does | Switch |
|---|---|---|
| CAP-422 | A draft sent while the person types gets the mentioned files read and the prompt prefilled, so the send starts sooner | `NEXUS_TYPING_ROOT=<folder>` |
| CAP-425 | The proxy's packing size follows the question: 250 words for a short one, up to 2,000 for work over several files | `NEXUS_PACK_AUTO_BUDGET=1` (proxy) |
| CAP-428 | A data sweep visits its slices in the order a scheduler decides, including your own WebAssembly scheduler | request field `scheduler` of `/v1/nexus/sweep/run` and `/stream` |
| CAP-432 | One prompt answered with two candidate weight overlays side by side | `POST /v1/nexus/shadow/delta` and `/test` |
| CAP-433 | A chat answer comes back as its first paragraph plus a handle for each further section | request header `x-nexus-outline: 1` |
| CAP-440 | A chat whose model fails is answered by a smaller one, or from the memory store | `NEXUS_DEGRADE_MODELS=a,b` (proxy) |
| CAP-434 | Adds one line with the operating system, shell, path separator, time zone, locale and local time to chat requests | `NEXUS_ENV_CONTEXT=1` |
| CAP-437 | A long last message ("material, blank line, question") is cut to the lines the question is about | `NEXUS_CONTEXT_FOLD_WORDS=<n>` |
| CAP-415 | A long history keeps the last 3 turns, tagged facts and the older lines the last message is about | `NEXUS_CONTEXT_FOLD_WORDS=<n>` |

## How it works

`/v1/chat/completions` and `/api/chat` add the line as a system message after the caller's own
system prompt. A request with `"nexus_auto_context": false` gets nothing. On Unix the UTC offset
comes from the operating system. Elsewhere the line says UTC.

Folding happens only when a request has more than `<n>` words (at least 64). Every message has
passed the content gate first. The working copy is an in-memory database that is dropped with the
request.

With `x-nexus-outline: 1` on a non-streamed chat request, the whole answer is generated as usual,
then the content is cut to its first block and `nexus_proofs` lists the other sections.
`GET /v1/nexus/answer/proof/<id>` returns one (management token when one is set). Sections are held
in memory, at most 32 MiB, and the header is refused in zero-retention mode. It saves what the client
has to show and send back, not generation time. The desktop chat does not use it yet.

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

CAP-415 and CAP-437, same model, `NEXUS_CONTEXT_FOLD_WORDS=1500`, one run of
`scripts/real/measure_context_fold.py`
([run](../../HistoryTest/runs/2026-12-26_230516Z_runtime_0966df4/RUN.md)). Each case asks for one
door code.

| Cases | Off: right, seconds per answer | On: right, seconds per answer |
|---|---|---|
| Document that fits the model's window (8) | 8, 63 | 7, 3 |
| Document too long for the server (8) | 0 (refused) | 7, 3 |
| Long chat, fact tagged `FACT:` (4) | 4, 28 | 4, 10 |
| Long chat, fact in an ordinary sentence (4) | 4, 28 | 4, 9 |

An [earlier run](../../HistoryTest/runs/2026-12-26_223601Z_runtime_a4d49c1/RUN.md) kept only tagged
lines of old turns and got 0 of 4 on ordinary sentences, so the older lines related to the last
message are now kept too. That fix was made after seeing these cases, so their score after it is
not an independent check.

Folding trades a little accuracy on requests that already fit (7 of 8 against 8 of 8) for speed,
and answers requests that were refused before. That is why it stays a switch.

CAP-425, proxy in front of the runtime, same model, one run of `scripts/real/measure_pack_budget.py`
([run](../../HistoryTest/runs/2026-12-26_233338Z_proxy_457c450/RUN.md)):

| Cases (6 each) | Off: right, prompt tokens, seconds | On: right, prompt tokens, seconds |
|---|---|---|
| Short sum after a long chat | 4, 1338, 3 | 3, 722, 1 |
| Code stated about 400 words back | 6, 1289, 9 | 6, 691, 4 |
| Code stated about 1,200 words back, asked as multi-file work | 4, 1349, 12 | 6, 2493, 26 |

The sums are within what this small model gets wrong by chance. A short question about something
further back than about 250 words may lose it: that was not measured here.

CAP-440, proxy: with `NEXUS_DEGRADE_MODELS=mid,small` (up to three, largest first), a chat on
`/api/chat` or `/v1/chat/completions` whose model fails upstream is retried with those models. A
model larger than the free RAM is not started (read on Linux). If none answers, a non-streamed
request gets the matching entries of the proxy's memory store, labelled `nexus-evidence`. The
response header `x-nexus-degraded` says what answered. A mistyped model name also fails upstream, so
it is answered by a fallback too: read the header. Not measured for answer quality; it only replaces
an error.

CAP-438 (overnight goal envelope) is connected to the `nexus` terminal agent: see
[goal-envelope.md](goal-envelope.md).

## Typing warm-up (CAP-422)

`POST /v1/nexus/typing` with the body `{"model": ..., "messages": [...]}` (the last message is the draft, at most
16 KiB; management token when one is set). Files named as `@path` or as `file.rs:12` are read from the folder
`NEXUS_TYPING_ROOT`, the model reads the conversation so far (one token, thrown away), and both chat routes put the
same files in front of that message when it is sent. At most 4 files and 16 KiB of them; files over 64 KiB, hidden
files, key files and anything that resolves outside the folder are not read. Call it when the person pauses, not on
every key. The desktop chat does not call it yet.

Anyone who may chat with this server can then have the model quote files of that folder, so name only a folder you
would show them. With `NEXUS_ENV_CONTEXT=1` the time in the prompt changes each minute and can cost the reuse.

Measured (Qwen2.5-0.5B q8_0, CPU, 6 questions each about a 60-line file): answer after the send 12.7 s cold, 0.6 s
after the draft had been sent first; 6 of 6 right both ways. The warm-up itself took about 12 s, so the gain is what
fits into the typing time. Run `HistoryTest/runs/2026-12-27_004226Z_runtime_fa5a303`.

## Sweep schedulers (CAP-428)

Send `"scheduler": "top_k"`, `"round_robin"` or the name of your own `<name>.wasm` in the folder
`NEXUS_SCHEDULER_DIR` with a new sweep. The scheduler is asked for up to `slices_per_cycle` of the slices not yet
visited until all have a place; that order replaces `options.order`. A saved `state` keeps its own order. A plugin
exports `score(slice, step, task, router_milli) -> i32`, where `slice` is the position among the slices not yet
visited and `router_milli` is its BM25 score times 1,000. It may import nothing, has 100,000 fuel per call and 1 MiB
of memory, and a request can only name it, never upload it. Whether a scheduler finds answers sooner depends on the
scheduler; none was measured. The quorum-vote half of the trait is not used by the sweep.

## Shadow test of two overlays (CAP-432)

1. `POST /v1/nexus/shadow/delta` `{"model": "m", "candidate": "m-tuned", "name": "try1"}` writes `try1.nxdelta` in
   the models folder: for every tensor that differs, the bytes from the first to the last difference. Both `.nexus`
   files need the same tensors and sizes. It never overwrites.
2. `POST /v1/nexus/shadow/test` `{"model": "m", "delta_a": "try1", "delta_b": "try2", "prompt": "...",
   "max_tokens": 128}` answers the prompt once with each overlay, both at once, at temperature 0, and returns both
   answers and whether they differ. The model file is not written. Each branch uses a temporary copy of the model, so
   it needs about twice the model's size of free disk and memory. Models up to 8 GiB, answers up to 512 tokens.

Both routes need the management token when one is set. An overlay is bound to the SHA-256 of the model file it was
made from and refused for any other. `.nxm`, GGUF and other formats are not covered. The test prompt passes through
the chat template only; `/api/chat` settings such as catalogs or environment context are not added.

## Other Domain XI rows

CAP-426, 427, 431 and 436 were already partly reached and are not changed here. CAP-407 to 411 and
418 to 420 are handled with the engine rows.

## How it is secure

- Off by default (NIST SP 800-53 CM-7, least functionality).
- Every value is matched against an allow-list or bounded (CWE-20, CWE-117). The workspace path is
  never sent, only a short hash of it (CWE-200).
- The line tells the model which computer it runs on. It goes only to the model this server runs.

## How to use it

```sh
NEXUS_ENV_CONTEXT=1 NEXUS_CONTEXT_FOLD_WORDS=1500 nexus-runtime serve --models-dir ./models
```

## Dependencies

No new crate. `libc` (already pinned in `nexus-runtime`) is used for the local UTC offset.

## Limitations and known risks

- A small model can still misread the line.
- Folding drops text. A question about something whose words do not appear near the answer, or one
  that needs the whole document (a summary, a count), will be answered from too little. Lines are
  matched by words, not meaning. Leave the switch off for such work.
- Unrelated answers can change, because the prompt changes.

## Troubleshooting

No time or computer facts in answers: check that the variable is exactly `1` and that the request
does not send `nexus_auto_context: false`.
