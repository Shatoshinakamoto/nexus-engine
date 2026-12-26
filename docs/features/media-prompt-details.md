# Details for a short picture prompt (experimental, `LTX-E13`)

## 1. Overview

People type short prompts: "a red apple on a wooden table". Picture models were trained on longer descriptions, so many
programs let a chat model rewrite the prompt first. NEXUS can now do that too, with stricter rules: a chat model on this
computer may **add** a few words about light, surroundings and materials **behind** the typed prompt. It can never change
or remove a typed word, and it can never add a person, a name, a number or text.

It is off by default twice: the whole media studio needs `NEXUS_MEDIA_STUDIO=1`, and even then nothing is added unless a
request asks for it. The idea of a prompt helper is from LTX Desktop by Lightricks (Apache-2.0); no code of it is used
(`CREDITS.md`, [LTX concepts plan](../roadmap/LTX-CONCEPTS-PLAN.md)).

## 2. What was measured, and why the free rewrite was dropped

48 typed prompts (3 to 9 words: objects, animals, places, scenes with counts), Gemma 2 2B as the chat model and
SD-Turbo at 512x512 in 2 steps. Each picture is scored with CLIP ViT-B/32 against the **typed** prompt, so a variant only
wins when the picture shows better what the person asked for. Variants of the same prompt and seed are compared in pairs.

@@E13TABLE@@

The free rewrite ("improve this prompt") was tried first. The small model invented people ("John paints a red apple") and
lost counts ("three candles" became "candles"). That is why the typed words are now out of the model's reach.

## 3. How it works

1. The typed prompt passes the content gate.
2. A prompt with 20 or more words is left alone, and so is one this helper has already extended.
3. The chat model gets a fixed instruction and the typed prompt, and may write 60 tokens in at most 30 seconds.
4. From its answer only short, plain phrases are kept: letters, spaces, hyphens and apostrophes, at most five words each and
   eight phrases, no phrase that repeats a typed word of four letters or more, nothing about people, text, brands or cameras.
5. The kept phrases go behind the typed prompt, and the finished prompt passes the content gate again.

The same prompt, model and seed give the same details. Any failure gives back the typed prompt with the reason:

| `result` | Meaning |
|---|---|
| `added` | details were added |
| `already-detailed` | this prompt was made here before; it is never extended twice |
| `long-enough` | 20 words or more, or the result would be longer than a prompt may be |
| `model-unavailable` | the chat model is not installed or cannot be loaded |
| `too-slow`, `model-failed` | the model took over 30 seconds, or failed |
| `nothing-to-add` | no phrase of the answer passed the rules |
| `blocked` | the finished prompt did not pass the content gate |

Code: `crates/nexus-runtime/src/media_prompt.rs`.

## 4. How it is secure

| Threat | Control | Reference |
|---|---|---|
| The model's answer carries instructions, markup or a web address | the answer is text to check, never an instruction; only plain short phrases pass, a phrase with any other character is dropped whole | CWE-77, OWASP LLM01 |
| The model adds a person, a name or a brand nobody asked for | a word list and a rule against capitalised words; such a word only comes from the person | OWASP LLM05 |
| Harmless words together mean something forbidden | the content gate checks the typed prompt, the finished prompt, and the picture request again | NIST AC-3 |
| Somebody else loads models or uses up the computer | management token on the route; bounded prompt, tokens, time and phrases; at most 512 remembered prompts, as SHA-256 digests only | CWE-306, CWE-400 |
| A failure shows internals | fixed reasons; nothing of the model's answer is shown except the kept phrases | CWE-209 |

## 5. How to use it

```bash
NEXUS_MEDIA_STUDIO=1 nexus-runtime serve &
curl -s http://127.0.0.1:11436/v1/nexus/media/prompt/details -H 'content-type: application/json' \
  -d '{"prompt":"a red apple on a wooden table","model":"gemma-2-2b-it-hf","seed":1}'
# {"typed":"a red apple on a wooden table","details":["soft light", ...],"prompt":"a red apple on ..., soft light, ...","result":"added"}
```

| Field | Type | Default | Allowed |
|---|---|---|---|
| `prompt` | text | required | 1 to 2,000 characters |
| `model` | text | required | an installed chat model |
| `seed` | whole number | 0 | 0 always gives the model's first choice; another seed gives other details |

The [assistant's queue](media-assistant-queue.md) takes the same as `details: {model, seed}` of an item. With
`NEXUS_MANAGEMENT_TOKEN` set, send it as `Authorization: Bearer`.

## 6. Dependencies

No new packages. The numbers above used Gemma 2 2B (Gemma Terms of Use) and SD-Turbo (Stability AI community licence); neither
comes with NEXUS.

## 7. Limitations and known risks

* English prompts only: the word lists are English, and a phrase with other letters is dropped.
* A small chat model writes much the same words for every prompt. A larger one may do better; that is not measured.
* A chat model of 2 GB has to be in memory beside the picture engine, or be loaded for it.
* The word list cannot know every name. The content gate is the control that counts.

## 8. Troubleshooting

| What you see | Fix |
|---|---|
| 404 | start the runtime with `NEXUS_MEDIA_STUDIO=1` |
| `model-unavailable` | check the name in `GET /v1/models`, and the runtime's log |
| `nothing-to-add` | try another `seed`; the model's phrases all broke a rule |

## 9. Test evidence

`ltx_e13_only_short_plain_phrases_are_kept` in `media_prompt.rs` and the details part of
`crates/nexus-runtime/tests/ltx_media_studio.rs`. Study: 48 prompts, @@E13PICS@@ pictures, 2026-12-26. Run: @@RUN@@.
