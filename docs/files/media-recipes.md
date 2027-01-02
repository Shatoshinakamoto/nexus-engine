# `registry/media-recipes.json` and `<models>/media-recipes.json`

**What it is.** The list of [media recipes](../features/media-recipes.md) (`LTX-E12`). The first file is part of the
program (built in when it is compiled). The second one is optional and yours: it lies in the runtime's models folder and
is read on every request, so a change works at once.

**Who reads it.** `crates/nexus-runtime/src/media_recipes.rs`. The form is in
`registry/schemas/media-recipes.schema.json`; `tests/test_ltx_media_recipes.py` compares both with the code.

## Form

```json
{
 "schema": "nexus-media-recipes/1",
 "recipes": [
  {
   "id": "ink-drawing",
   "title": "Ink drawing",
   "about": "A black ink drawing on white paper.",
   "engine": "sd2",
   "devices": ["cpu"],
   "settings": {"width": 512, "height": 512, "steps": 25, "guidance": 7.5},
   "adapter": {
    "name": "ink",
    "trigger": "ink drawing",
    "strength": {"min": 0.4, "default": 0.8, "max": 1.2},
    "licence": "mit",
    "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
   },
   "licences": ["openrail++"]
  }
 ]
}
```

| Field | Type | Needed | Meaning and security effect |
|---|---|---|---|
| `id` | text | yes | 1 to 64 of `a-z 0-9 . _ -`. A built-in id cannot be used again (CWE-290) |
| `title`, `about` | text | yes | up to 80 and 400 characters on one line |
| `engine` | one of `sd-turbo`, `sd2`, `sdxl`, `sana`, `instruct-pix2pix`, `video-zero`, `musicgen` | yes | a new engine needs code, so a file can never start an unknown one |
| `needs_picture` | true or false | for `instruct-pix2pix` | the recipe changes a picture (`sd-turbo` and `instruct-pix2pix` only) |
| `devices` | `["cpu"]` | yes | every engine of this build runs on the processor |
| `settings` | numbers | no | `width`, `height`, `steps`, `guidance`, `picture_guidance`, `change`, `frames`, `fps`, `seconds`; what is left out, the engine decides |
| `adapter` | object | no | a LoRA in `<models>/image-adapters/<name>.safetensors`, for `sd2` only. `trigger` is put in front of a prompt that lacks it; `strength` is a range inside 0 to 2; `licence` is the adapter's own; `sha256` makes the runtime refuse a changed file (CWE-494) |
| `licences` | list of ids | yes | ids of `registry/unx-license-flags.json`. The licence gate compares them with `NEXUS_LICENCE_ACCEPTED` (CWE-863) |
| `source` | object | no | `repo` and `revision` (a commit of 40 digits) on Hugging Face, and `file` for an adapter. For the person; the runtime does not download |

Limits: 256 KiB, 64 recipes, no symbolic link, no other fields.

## Entries

All eight entries were added on 2026-12-26 for `LTX-E12`. Their models are the pinned test models of
`scripts/real/models.lock.json` at the same commit.

| Entry | Model | Licence ids | Why it is there |
|---|---|---|---|
| Quick picture, Repaint a picture | `stabilityai/sd-turbo` | `stabilityai-ai-community` | the fastest engine, also for a second version of a picture |
| Large picture | `Efficient-Large-Model/Sana_Sprint_0.6B_1024px_diffusers` | `apache-2.0`, `gemma` | 1,024 pixels in two steps |
| Careful picture, Short clip | `sd2-community/stable-diffusion-2-1-base` | `openrail++` | many steps, adapters, words to avoid; the clip engine uses the same model |
| SDXL picture | `stabilityai/stable-diffusion-xl-base-1.0` | `openrail++` | the largest picture model |
| Edit by instruction | `timbrooks/instruct-pix2pix` | `mit` | the only engine that follows an instruction |
| Music clip | `facebook/musicgen-small` | `cc-by-nc-4.0` | the only music engine; not for commercial use |

## Changing it

Change the file, then run `python3 -m unittest tests.test_ltx_media_recipes` and
`cargo test -p nexus-runtime --lib media_recipes`. A new built-in recipe needs a model that is in `models.lock.json` and a
reviewer who read its licence. The risk of a careless entry is a wrong licence id: the person would be told a wrong
condition, although the gate still reads the real licence from the model folder.
