# Media recipes: ways to make a picture, a clip or music as data (experimental, `LTX-E12`)

## 1. Overview

NEXUS has seven engines for pictures, clips and music. Each has its own model folder, its own useful numbers and its own
licence, so a person who wants "a quick picture" has to know that this means SD-Turbo, 512 by 512 and 2 steps. A
**recipe** writes that down once: a name, one sentence, the engine, good numbers, an optional adapter, the licences and
where the model comes from. A new way to make something is then a few lines of JSON and no code.

The idea comes from the tool list of LTX Desktop by Lightricks (Apache-2.0). Only the idea is used; no LTX code is in
NEXUS (`CREDITS.md`, [LTX concepts plan](../roadmap/LTX-CONCEPTS-PLAN.md)).

The feature is **off by default**. `NEXUS_MEDIA_STUDIO=1` turns on the recipes, the
[prompt details](media-prompt-details.md) and the [assistant's queue](media-assistant-queue.md). Without it their
routes answer 404 and nothing else changes.

Eight recipes are built in (`registry/media-recipes.json`):

| Recipe | Engine | What it makes |
|---|---|---|
| Quick picture (`quick-picture`) | `sd-turbo` | 512 x 512 in 2 steps |
| Large picture (`large-picture`) | `sana` | 1,024 x 1,024 in 2 steps |
| Careful picture (`careful-picture`) | `sd2` | 512 x 512 in 25 steps; takes adapters and words to avoid |
| SDXL picture (`xl-picture`) | `sdxl` | 1,024 x 1,024 in 25 steps |
| Repaint a picture (`repaint-picture`) | `sd-turbo` | an existing picture from a new description |
| Edit by instruction (`edit-by-instruction`) | `instruct-pix2pix` | "make it winter" applied to a picture |
| Short clip (`short-clip`) | `video-zero` | 8 silent frames |
| Music clip (`music-clip`) | `musicgen` | 10 seconds of music |

## 2. How it works

```mermaid
flowchart LR
  B[built-in recipes] --> L[list: ready or what is missing]
  O[own file in the models folder] --> L
  L --> A[the person picks one and types a prompt]
  A --> F[fill in: numbers, trigger words, adapter strength]
  F --> C[check against the engine's own limits]
  C -->|resolve| R[route and body, the caller sends it]
  C -->|assistant queue| J[job in the queue]
```

The code is `crates/nexus-runtime/src/media_recipes.rs`.

* **Listing** (`GET /v1/nexus/media/recipes`) says for every recipe whether it is `ready` and, if not, what is missing:

  | Code | Meaning |
  |---|---|
  | `model-not-installed` | the engine's model folder is not in the models folder |
  | `engine-off` | the engine waits for its own switch (`NEXUS_SDXL=1`, `NEXUS_SANA=1`) |
  | `other-engine-first` | with the current switches another engine would answer, so the result would not be what the recipe says |
  | `adapter-not-installed` and other `adapter-` codes | the adapter file is missing or unusable |
  | `safety-model-not-installed` | no picture is made without the picture safety model |
  | `licence-not-accepted` | the operator set `NEXUS_LICENCE_ACCEPTED` and this licence is not in it |

* **Filling in** (`POST /v1/nexus/media/recipes/resolve`) returns the existing route and the body for it. Nothing runs:
  the caller sends the body to that route, and every check of the route applies as always.
* **The recipe keeps its engine.** If the person's numbers would move the request to another engine (more steps,
  guidance), the answer is `settings-need-another-engine:<name>` and not a picture from a model with another licence.
* **An adapter's trigger words** are put in front of a prompt that lacks them; a strength outside the recipe's range is
  refused.
* **Downloads:** the runtime does not download anything. `source` names the repository and the exact commit, for the
  person or for a program that installs models behind the licence question (`LTX-D1`, open).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A recipe file starts something it should not | a recipe is data: a fixed list of engines and fields, unknown fields are refused, it cannot name a program, an address or a path | CWE-20, CWE-94 |
| A huge or linked file | at most 256 KiB and 64 recipes; a symbolic link is refused | CWE-400, CWE-59 |
| An own recipe pretends to be a built-in one | an id of a built-in recipe is refused | CWE-290 |
| A typing error in a licence id looks accepted | only ids of `registry/unx-license-flags.json`; the licence gate decides again when the model loads | CWE-863, NIST AC-3 |
| Model files change under a recipe | the source is a repository at a commit of 40 digits; an adapter can carry a SHA-256, checked before use | CWE-494, NIST SI-7 |
| Internals leak through errors | fixed texts; at most a position, an allow-listed id or a number limit | CWE-209 |
| Anybody uses the routes | management token, like the other management routes; off by default | NIST AC-3 |

The prompt check, the picture classifier, the consent rule for outside pictures and the provenance mark are in the
routes and jobs that run the result. A recipe cannot switch any of them off.

## 4. How to use it

```bash
NEXUS_MEDIA_STUDIO=1 nexus-runtime serve --port 11436 --models-dir ~/models

curl -s http://127.0.0.1:11436/v1/nexus/media/recipes

curl -s -H 'content-type: application/json' http://127.0.0.1:11436/v1/nexus/media/recipes/resolve \
  -d '{"recipe": "quick-picture", "ask": {"prompt": "a lighthouse in a storm", "seed": 7}}'
```

`ask` takes `prompt` (at most 2,000 characters), `avoid`, `seed`, `strength` (adapters) and `settings` (numbers that
replace the recipe's). A recipe that changes a picture takes `picture`, the id of a stored output; without it the answer
says `"still_needed": ["picture"]`.

Your own recipes go into `<models>/media-recipes.json`. The format is described in
[the files page](../files/media-recipes.md).

## 5. Dependencies

No new crates or packages. The Python test uses `jsonschema` when it is installed.

## 6. Limitations and known risks

* Recipes run on the processor only, because every media engine of this build does.
* Adapters work on the `sd2` engine only.
* The list says what is missing but does not install it. The one-click part is `LTX-D1`.
* `other-engine-first` is judged with the recipe's own numbers. A request with other numbers is judged when it is made.
* A licence id in an own recipe is what its author wrote. The gate reads the licence from the model folder itself when
  the model loads, and that reading decides.

## 7. Troubleshooting

| What you see | Fix |
|---|---|
| 404 on every route here | start the runtime with `NEXUS_MEDIA_STUDIO=1` |
| `own_file_fault` in the list | the sentence names the line or the recipe and the rule it breaks; built-in recipes still work |
| `settings-need-another-engine:<name>` | use the recipe of that engine, or leave out the number |
| 409 with a sentence | something is missing on this computer; the list shows the same sentence |

## 8. Test evidence

`crates/nexus-runtime/src/media_recipes.rs` (unit tests), `crates/nexus-runtime/tests/ltx_media_studio.rs` (the real
routes) and `tests/test_ltx_media_recipes.py` (schema, pinned commits, licence ids). Run: @@RUN@@.
