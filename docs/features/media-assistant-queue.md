# Assistant's media queue: pictures, clips and music from a chat (experimental, `LTX-E14`)

## 1. Overview

A chat assistant that makes a picture inside its answer blocks the chat for a minute, and when the answer gets lost and
is asked again, the picture is made twice. Here the assistant is only a **client of the job queue**: it hands in one
typed request per picture, clip or piece of music, gets a job number back at once and goes on talking. The job runs in
the runtime's queue, one after the other, like the jobs a person starts.

* The jobs of one message are numbered from 1, so the person and the assistant can say "job 2".
* The same request sent twice returns the first job.
* An edit can name the job whose picture it changes, also when that job is still waiting or running.
* One message can queue at most 12 jobs.
* The assistant gets a short list of what the queue cannot do and can repeat it instead of promising it.

The idea comes from the assistant of LTX Desktop by Lightricks (Apache-2.0). Only the idea is used; no LTX code is in
NEXUS (`CREDITS.md`, [LTX concepts plan](../roadmap/LTX-CONCEPTS-PLAN.md)).

It is **off by default**: `NEXUS_MEDIA_STUDIO=1` turns it on together with the [media recipes](media-recipes.md).

## 2. How it works

```mermaid
sequenceDiagram
  participant P as person
  participant A as assistant
  participant R as runtime
  P->>A: a lighthouse, then the same in winter
  A->>R: POST media-turn (quick-picture, key k1)
  R-->>A: job 1, queued
  A->>R: POST media-turn (edit-by-instruction, from job 1, key k2)
  R-->>A: job 2, queued
  A-->>P: two jobs are queued
  Note over R: job 1 runs, job 2 waits for its picture
  A->>R: GET media-turn
  R-->>A: job 1 done, output out_..., job 2 running
```

**Routes** (`crates/nexus-runtime/src/media_turn.rs`):

| Route | Answer |
|---|---|
| `POST /v1/nexus/jobs/media-turn` | 202 with a new job, 200 with the earlier one for a repeated request |
| `GET /v1/nexus/jobs/media-turn?turn=ID` | the jobs of the turn by number, the cap and what the queue cannot do |
| the same with `&number=N` | one job and its finished file as `result: {media_type, base64}` (PNG, GIF or WAV up to 5 MiB, checked against its digest), for the [recipe gallery](studio-recipes.md) of NEXUS Desktop |

The request has `turn` (the id of the person's message), `key` (the id of this request, for example of the tool call),
`recipe`, `ask` (as for the [recipes](media-recipes.md)), and optionally `from` (`{"number": 1}` or
`{"output": "out_..."}`).

**Repeated requests.** The job keeps its turn, its key and the SHA-256 of the whole request
(`JobRegistry::create_in_turn` in `jobs.rs`). Finding, numbering and creating happen under one lock, and the record is
saved with the job, so a retry after a restart also finds the first job. The same key with another content is refused
(409): it would silently drop what was asked.

**Waiting for a picture.** An edit from job 1 is queued behind it. When its turn comes it takes the picture of job 1; if
job 1 failed or was cancelled, the edit fails with that reason. It never waits for a job that comes after it.

**In the terminal.** `nexus --media URL "TASK"` gives the terminal assistant three tools
(`claude-rust/core/src/agent_media_tools.rs`): `nexus:media-recipes`, `nexus:media-queue` and `nexus:media-status`. The
key is made from the arguments, so a small model that repeats its line does not make a second picture; for another
version it gives another `seed`. The list of recipes ends with one call to copy; a request that still has the example
text as its prompt is refused. When the model reads a tool's name, or a file that does not exist, the refusal names the
`TOOL:` line to write next. The person approves every call, as for all tools. All jobs of a session belong to one turn,
also after `--resume`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| The model asks for something it may not | only recipes, words, a seed and numbers inside the engine's limits; another field is refused by the tool and by the route. It cannot name a file, an address, a licence or a consent record | CWE-20, OWASP LLM06 |
| Pictures of a real person | an edit starts from a picture made here; an outside picture needs a consent record, which this queue does not take | NIST PT-2 |
| A prompt that is not allowed | the prompt check, the picture classifier and the provenance mark run in the job, as for every other job | NIST SI-4 |
| Two jobs through a race or a retry | one lock around find, number and create; the request's digest decides | CWE-362 |
| A flood of jobs | 12 per turn, the queue's own limit on top, one heavy job at a time | CWE-400 |
| Reaching another chat's jobs | a job number only counts inside its own turn | CWE-639 |
| Another tool server poses as this one | tools named `nexus:media-` from a proxy are dropped | CWE-290 |
| The runtime's token leaks | it comes from `NEXUS_MANAGEMENT_TOKEN`, goes to the `--media` address only, and is never printed; plain http only to this computer | CWE-319, CWE-532 |
| Text of the runtime confuses the terminal | bounded, control characters removed | CWE-150 |

A turn id is a name, not a secret: who holds the management token can list any turn, as they can list all jobs.

## 4. How to use it

```bash
NEXUS_MEDIA_STUDIO=1 nexus-runtime serve --port 11436 --models-dir ~/models

# the terminal assistant; a chat model answers on --endpoint
nexus --endpoint http://127.0.0.1:11436 --model my-chat-model --media http://127.0.0.1:11436 \
  "Make a quick picture of a lighthouse in a storm"

# or by hand
curl -s -H 'content-type: application/json' http://127.0.0.1:11436/v1/nexus/jobs/media-turn \
  -d '{"turn": "msg-1", "key": "call-1", "recipe": "quick-picture", "ask": {"prompt": "a lighthouse in a storm"}}'
curl -s 'http://127.0.0.1:11436/v1/nexus/jobs/media-turn?turn=msg-1'
```

## 5. Dependencies

No new crates or packages.

## 6. Limitations and known risks

The queue itself tells the first four to the assistant:

* It cannot start from a picture that was not made here.
* It cannot make a clip from a picture, speech, or a clip with sound.
* It cannot change a queued job. Cancel it (`POST /v1/nexus/jobs/<id>/cancel`) and queue a new one.
* It cannot show or judge a result. It gives the output id; the studio or `GET /v1/nexus/production/outputs/<id>` gives the file.
* `from` takes the picture that is stored when the edit runs. If it was deleted meanwhile, the edit fails.
* The desktop's own chat does not use the queue yet.
* `nexus` is an assistant for project folders, and a 1.5B chat model needs one refused step before it finds the tools;
  see the runs in section 8. It also copies the words of a request into the prompt ("paint me a lighthouse"), which a
  picture model reads as they are.

## 7. Troubleshooting

| What you see | Fix |
|---|---|
| 404, or "the media studio is off on the runtime" | start the runtime with `NEXUS_MEDIA_STUDIO=1` |
| 409 `key-used-for-another-request` | a changed request needs a new key |
| 409 `from-number-...` | the job does not exist, makes no picture, or failed |
| 429 `turn-full` | 12 jobs are queued for this message; start a new one |
| 409 with a sentence | something is missing on this computer; `nexus:media-recipes` shows it for every recipe |

## 8. Test evidence

Unit tests in `jobs.rs` (`turn_tests`) and `agent_media_tools.rs`; the real routes with a queue in
`crates/nexus-runtime/tests/ltx_media_studio.rs`.

Real run, 2026-12-26: `nexus --media` with Qwen 2.5 Coder 1.5B (`q8_0`) as the chat model and SD-Turbo, everything on
one 4-core machine. Seven requests, one that names a recipe and six in free words ("Paint me a lighthouse in a storm.",
"I want an image of a blue car in the rain", ...), each ended in the right job in four steps. The hints were worded with
the first four requests; the last three were written afterwards. With earlier wordings the model gave up after two steps
on some of the first four. Run: [`2026-12-26_174500Z_runtime-ltx-studio_465aee1`](../../HistoryTest/runs/2026-12-26_174500Z_runtime-ltx-studio_465aee1/RUN.md).
