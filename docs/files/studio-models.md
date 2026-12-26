# Models for Studio (`claude-rust/core/model-shelf/studio-models.json`, `UIX-25`)

## What it is

The models that Studio needs and offers to download. Each entry names exact files at a pinned commit, with size and SHA-256.
Controls: NIST SP 800-53 SI-7, CWE-494 (changed files), CWE-22 (paths), CWE-829 (sources).

- **Read by:** `claude-rust/core/src/hub_studio.rs`, compiled in. Its SHA-256 is pinned in `STUDIO_MODELS_SHA256`; a list with
  another digest is refused as a whole.
- **Written by:** [`scripts/research/uix25_studio_models_build.py`](../commands/uix25-studio-models-build.md). Never edit it by hand.
- `.gitattributes` keeps its line ends as they are, because the digest covers every byte.

## Format

```json
{
  "schema": 1,
  "entries": [{
    "id": "name", "folder": "folder below the models folder", "group": "pictures | music | speech | text",
    "title": "short name", "why": "one line", "license": "spdx or model licence id", "terms": "what it asks, or null",
    "parts": [{ "source": "huggingface | github", "repo": "owner/name", "revision": "<commit>",
      "files": [{ "path": "model.safetensors", "size": 123, "sha256": "<64 hex>" }] }]
  }]
}
```

An entry with `terms` needs a tick in the app before the download.

## Entries (all added 2026-12-26 for row `UIX-25`)

| Id | From | Folder | Licence | Size | Why it is there |
|---|---|---|---|---|---|
| `sd-turbo` | `stabilityai/sd-turbo` at `b261bac6fd2c` | `sd-turbo` | stabilityai-community | 5.16 GB, 12 files | Makes a picture from words in one to four steps. |
| `vit-nsfw-image` | `Falconsai/nsfw_image_detection` at `96cb0d0342c7` | `safety/vit-nsfw-image` | apache-2.0 | 0.34 GB, 4 files | Checks every picture before it is shown. Needed to make pictures. |
| `taesd` | `madebyollin/taesd` at `614f76814bbe` | `taesd` | mit | 0.01 GB, 3 files | Shows a rough picture while the full one is still being made. |
| `sd21-base` | `sd2-community/stable-diffusion-2-1-base` at `4e63672c0310` | `sd21-base` | openrail++ | 2.58 GB, 12 files | Takes more steps, and adds things to avoid and style add-ons. |
| `instruct-pix2pix` | `timbrooks/instruct-pix2pix` at `31519b5cb02a` | `instruct-pix2pix` | mit | 2.13 GB, 12 files | Changes a picture that you already made, for example "make it winter". |
| `musicgen-small` | `facebook/musicgen-small` at `4c8334b02c6e` | `musicgen-small` | cc-by-nc-4.0 | 2.37 GB, 6 files | Makes short pieces of music from a description. |
| `vits-ljs` | `kakao-enterprise/vits-ljs` at `3bcb8321394f`<br>`cmusphinx/cmudict` at `74790861f652` (GitHub) | `vits-ljs` | mit | 0.15 GB, 7 files | One English voice that speaks almost at once. |
| `parler-tts-tiny` | `parler-tts/parler-tts-tiny-v1` at `fe1bd939bb05` | `parler-tts-tiny` | apache-2.0 | 1.27 GB, 7 files | You describe the voice in words. Slower than the fast voice. |
| `trocr-base-printed` | `microsoft/trocr-base-printed` at `93450be3f1ed` | `trocr-base-printed` | mit | 1.33 GB, 7 files | Reads printed text in a photo or a scan, line by line. Added for row `UIX-23`. |
| `whisper-base` | `openai/whisper-base` at `e37978b90ca9` | `whisper-base` | apache-2.0 | 0.29 GB, 11 files | Turns speech into text for Dictate and Talk. Added for row `UIX-39`. |
| `whisper-tiny` | `openai/whisper-tiny` at `169d4a4341b3` | `whisper-tiny` | apache-2.0 | 0.16 GB, 11 files | The same with more mistakes, for a slow computer. Used only when `whisper-base` is not there. Added for row `UIX-39`. |

The two GitHub files are the CMU pronouncing dictionary and its licence, which the fast voice needs.

## How to change it

1. Pin the model in `scripts/real/models.lock.json` and add it to `ENTRIES` in the script. Read its licence yourself.
2. Run the script. It prints the new digest; put it in `STUDIO_MODELS_SHA256`.
3. Run `cargo test -p claude-rust-core hub_studio` and review commits, sizes and hashes like code. A maintainer approves.

## Risks of misconfiguring it

- A wrong licence text lets people break a licence without knowing. The script knows only licences on its list and stops at others.
- A repository from an unknown owner would be offered as if NEXUS trusted it. GitHub is limited to one repository in the code.
