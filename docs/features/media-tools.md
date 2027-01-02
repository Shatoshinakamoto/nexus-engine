# Media tools: edit sound, speech and pictures on your own computer (`DSV-50`, `DSV-51`, `DSV-53` to `DSV-57`)

## 1. Overview

Fourteen small tools for work that people often send to an online editor: clean a recording, cut it by deleting words from
its text, make captions, dub it into English, make a picture larger, remove its background, erase something from it. All of
them run in `nexus-runtime` on this computer. Nothing is uploaded to a company.

Tools can be joined into a **flow**: a short JSON text that says which tool runs after which. A flow can be saved and
shared, and a flow from somebody else can only edit media.

| Tool | What it does | Needs |
|---|---|---|
| `sound.clean` | Lowers steady noise (fan, hiss) | nothing |
| `sound.level` | Sets the loudness in LUFS (ITU-R BS.1770) without clipping | nothing |
| `sound.speed` | Changes the length and keeps the pitch | nothing |
| `sound.mix` | Lays one sound over another | nothing |
| `speech.words` | Writes down what is said, with a time for every word | speech-to-text |
| `speech.edit` | Takes out words, filler sounds and pauses; the recording is cut to match | nothing |
| `speech.captions` | SRT or VTT captions | nothing |
| `speech.clips` | Finds whole sentences of a chosen length, or with chosen words | nothing |
| `speech.cutlist` | The same cuts as a CMX 3600 file (`.edl`) for a video editor | nothing |
| `speech.say` | A built-in English voice reads a text | voice |
| `speech.dub` | Translates speech to English and speaks it at the same times | voice, speech-to-text |
| `picture.enlarge` | Two or four times as large on each side | enlarge |
| `picture.cutout` | Removes the background | cut-out |
| `picture.erase` | Fills marked places with what is around them | nothing |

`GET /v1/nexus/media/tools` answers this list with every setting, its range and usual value, and whether what a tool needs
is installed. That answer is the reference; this page does not repeat the settings.

## 2. How it works

```mermaid
flowchart LR
  U[upload or stored output] --> C{consent, mark,<br/>content gate}
  C --> S1[step 1] --> S2[step 2] --> S3[...]
  S3 --> M[mark: AI-generated<br/>or edited]
  M --> O[(output registry)]
```

- `media_flow.rs` has the tools and checks a flow completely before anything runs: known tools, known settings in their
  range, matching kinds, and only references to earlier steps. An error names the step.
- `media_flow_run.rs` runs it as a job. One job runs at a time, eight can wait, 32 are remembered until the runtime ends.
- `media_pcm.rs` and `media_sound.rs` decode and change sound. `speech_word_times.rs` finds word times from the attention
  of Whisper to the sound. `media_edit.rs` turns words into cuts, captions and clips. `image_tools.rs` runs the two picture
  networks and the eraser.
- A cut is moved to the quietest moment near it, so no word is clipped and nothing clicks.
- `speech.dub` speaks each line at the time of the original. A line that is too long is spoken up to 1.6 times faster, and
  after that the next line waits, because two voices at once cannot be understood.

### The format of a flow

```json
{
  "format": "nexus-media-flow-v1",
  "name": "Podcast",
  "inputs": { "rec": "sound" },
  "steps": [
    { "id": "clean", "tool": "sound.clean", "in": { "sound": "input.rec" } },
    { "id": "text", "tool": "speech.words", "in": { "sound": "clean" } },
    { "id": "cut", "tool": "speech.edit", "in": { "sound": "clean", "words": "text" },
      "set": { "remove_fillers": true, "max_pause_ms": 600 } },
    { "id": "loud", "tool": "sound.level", "in": { "sound": "cut.sound" }, "set": { "lufs": -16 } },
    { "id": "subs", "tool": "speech.captions", "in": { "words": "cut.words" } }
  ],
  "outputs": ["loud", "subs"]
}
```

| Key | Meaning |
|---|---|
| `format` | Always `nexus-media-flow-v1` |
| `name` | Optional, at most 80 characters |
| `inputs` | Name and kind (`sound` or `picture`) of at most 8 files |
| `steps` | 1 to 32 steps with `id`, `tool`, `in` (port of the tool to `input.name`, `step` or `step.port`) and `set` |
| `outputs` | What you get: `step`, or `step.port` when a step gives more than one thing |

Names have small letters, digits, `-` and `_`, at most 32.

## 3. How it is secure

Threats: a flow from a stranger; a hostile media file; a program on this computer that uses the routes; a person who wants
to remove an "AI-generated" mark or to use a voice without permission.

| Control | Reference |
|---|---|
| A flow is data: it cannot name a program, file, address or model | CWE-94, CWE-918, CWE-22 |
| Every setting has a type and a range; unknown names are refused; loops are impossible | CWE-20, NIST SI-10 |
| Files are found by SHA-256 or output id only, and the digest is checked after reading | CWE-22, NIST SI-7 |
| All routes need the management token when one is set, and only this computer can call them | CWE-862, NIST AC-3 |
| One job at a time, limits for waiting jobs, steps, file size (64 MiB), pixels, recording length and memory; jobs can be cancelled | CWE-400, CWE-770, NIST SC-5 |
| Pictures that come in, transcripts and texts to speak pass the [content gate](real-media-production.md). Without an image classifier all pictures are refused | OWASP LLM05 |
| The model files are compared with the SHA-256 in the program before they are read | CWE-494, NIST SI-7 |

### Marks

- A result is marked **AI-generated** if a step made speech or if any source carried that mark, also a damaged one. So
  editing does not wash the mark off.
- Any other result carries an **edit mark** in the file: what was done, with which models, and the SHA-256 of the sources.
  It does not say "AI-generated", because it is not.
- `POST /v1/nexus/production/verify-file` reads both. The marks are plain metadata: a program that saves the file again can lose
  them. They inform honest people and do not stop dishonest ones. C2PA manifests are written for AI-generated files only.

### Consent to copy a voice

A record that says "consent was given" can be typed by anybody. Two stronger forms exist now:

1. **Spoken.** `consent/spoken/start` gives a sentence with the person's name, the purpose and five random words. The
   person reads it aloud. `consent/spoken/finish` listens to the recording (10 minutes, three tries). The consent is good for
   **exactly that recording** as the sample of [voice cloning](real-media-production.md), and not for training.
2. **Signed.** `consent/export` signs a spoken consent, so that another computer of the same people can `import` it. It ends
   after at most 90 days and does not contain the name. A revocation can be exported and imported the same way, and only the
   signer can revoke.

Results that were made from a file with a consent belong to the same consent. If it is revoked, they are locked away too,
and an uploaded copy of such a file is refused. Consents and revocations are kept in `<models>/consents/consents.json`,
readable by the owner only.

**What a spoken consent does not prove:** who was speaking. Another person, or a good voice copy, can read the sentence. It
proves that somebody read this fresh sentence aloud, and it binds the consent to that recording.

## 4. How to use it

Install what the tools need (about 0.9 GB together; the first four are used by other features as well):

```bash
export NEXUS_REAL_MODELS="$HOME/nexus-models"
python3 -I scripts/real/fetch_models.py fetch whisper-tiny vits-ljs distilbert-nsfw-text vit-nsfw-image \
  realesr-general-x4v3 isnet-general-use
mkdir -p "$NEXUS_REAL_MODELS/safety"
mv "$NEXUS_REAL_MODELS"/{distilbert-nsfw-text,vit-nsfw-image} "$NEXUS_REAL_MODELS/safety/"
nexus-runtime serve --models-dir "$NEXUS_REAL_MODELS"
```

`whisper-tiny` is small and makes mistakes. A larger Whisper folder (`whisper-...`) gives better text and better dubbing.

**In NEXUS Desktop:** open **Studio**, card **Edit sound and pictures**. Pick a tool, choose the file, press Run. The
result is in the stored files at the end of the page; texts (words with their numbers, captions, clips, cut list) appear
in the card. The card is not shown while the runtime is stopped. Files can have 16 MiB together. Tools that need words
write them down first, and "Edit by text" also gives its cut list.

Run a flow:

```bash
api=http://127.0.0.1:11436/v1/nexus/media
sha=$(sha256sum talk.wav | cut -d' ' -f1)
curl -s "$api/upload" -H 'content-type: audio/wav' --data-binary @talk.wav
jq -n --slurpfile f podcast.json --arg s "$sha" '{flow: $f[0], inputs: {rec: {upload: $s}}}' > run.json
curl -s "$api/flow/run" -H 'content-type: application/json' -d @run.json      # {"job":"flow_...","ok":true}
curl -s "$api/flow/jobs/flow_..."                                             # state, step, results
```

Add `-H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN"` when a management token is set. A result with an `output` is a file:
`GET /v1/nexus/production/outputs/{id}`. A result with a `value` is a text, a word list or a cut list. An input can also be
`{"output": "out_..."}`, a file that NEXUS made before.

A program that works for somebody else, such as the node of the P2P-AI network, puts the file itself into the request
(`{"inline": "<base64>"}`) and sets `"keep": false`. Then nothing stays on this computer: a result has `data_base64` and is
given once. All files of a request and all files of an answer can have 16 MiB together. A file that belongs to a consent is
refused in this mode, because a revocation could not reach the result.

| Route | Body | Answer |
|---|---|---|
| `GET /v1/nexus/media/tools` | | tools, settings, `ready`, `pictures_ready` |
| `POST .../flow/check` | a flow | `steps`, or 422 with the reason |
| `POST .../flow/run` | `flow`, `inputs`, `keep` (usually `true`) | 202 and `job`; 422 faulty flow, 503 a model is missing, 429 too many jobs |
| `GET .../flow/jobs/{id}` | | `state` (`waiting`, `running`, `done`, `failed`, `cancelled`), `step`, `results`, `error` |
| `POST .../flow/cancel` | `job` | `ok` |
| `POST .../consent/spoken/start` | `subject`, `purpose` | `id`, `sentence` |
| `POST .../consent/spoken/finish` | multipart `id`, `file` | the consent `id`, or 422 with what was `heard` |
| `POST .../consent/export` | `id`, `days` (1 to 90, usually 30) | `consent` |
| `POST .../consent/import` | the `consent` object | `ok` |

Word times are also in the OpenAI-style route: `POST /v1/audio/transcriptions` with `response_format=verbose_json` and
`timestamp_granularities[]=word`. Translations have no word times.

## 5. Dependencies

No new crate. Two new models, pinned by revision and SHA-256 in `scripts/real/models.lock.json`, never bundled:

| Model | Use | Licence |
|---|---|---|
| `realesr-general-x4v3` (Real-ESRGAN, 1.2 M parameters, 4.9 MB) | `picture.enlarge` | BSD-3-Clause |
| `isnet-general-use` (IS-Net of the DIS project, 44 M parameters, 176 MB) | `picture.cutout` | Apache-2.0; the copy on Hugging Face has no licence field |

Both are safetensors files, so no Python pickle is read. They are written in Rust again from the published structure.

## 6. Limitations and known risks

- Measured on a 4-core cloud computer without a GPU, release build, on 2026-12-26: cleaning, writing down, cutting and
  listening again for 11 seconds of speech took 4.0 s; cut-out, erase and enlarge of one 480 x 343 picture took 15.8 s
  together. There is no GPU path. Times on a Windows PC were not measured.
- Enlarging guesses fine detail. Do not use it to read a number plate or to recognise a face.
- `picture.erase` is good for small things on a calm background. A large erased area looks smeared.
- `speech.dub` speaks English with one voice for all speakers. It does not copy the original voice.
- Word times come from the attention of the model and are usually within 0.1 s; a word next to a long pause can be worse.
- Sound can be up to 10 minutes long. A video file is not edited: use the cut list in a video editor.
- `mix`, `level` and `clean` work on the whole recording, not on a part of it.
- The desktop card runs one tool at a time. Joined flows of your own still go through the routes above. Dubbing with
  your own lines has no form in the card.
- A provider computer can run these tools for others: start the runtime with `--profile p2p-ai --p2p-media`
  ([P2P-AI profile](p2p-ai-profile.md)). There the files travel inside the request and no result is kept.

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `step x: speech-to-text is not installed` | Fetch a Whisper folder (section 4) |
| `input p: content-blocked...` for every picture | `pictures_ready` is `false`: put `vit-nsfw-image` in `<models>/safety/` |
| `upload-not-found` | Send the file to `/v1/nexus/media/upload` first, with its real content type |
| `output-quarantined` | The consent for this file was revoked |
| `two recordings with different consents cannot be joined` | Use one consent for both, or make two results |
| `spoken-consent...` with `heard` | The sentence was not understood: read it slowly in a quiet room, or use a larger Whisper model |

## PC checks (open)

| Id | Check | State |
|---|---|---|
| `DSV-PC-1` | On the Windows PC, in NEXUS Desktop with the runtime running: open **Studio**, look at the card **Edit sound and pictures** (layout, light and dark), run **Set the loudness** on a WAV file and **Make larger** on a picture, cancel one long job, and check that the result is in the stored files. The card was never looked at in a desktop window. | open |

## 8. Test evidence

`HistoryTest/runs/`: [`2026-12-26_205813Z`](../../HistoryTest/runs/2026-12-26_205813Z_media-tools_d7255f7/RUN.md) (library and code audit), [`2026-12-26_210743Z`](../../HistoryTest/runs/2026-12-26_210743Z_media-tools-real_d7255f7/RUN.md) (real models), [`2026-12-26_212432Z`](../../HistoryTest/runs/2026-12-26_212432Z_media-tools_d31b180/RUN.md) (with the provider switch)

By hand: `cargo test -p nexus-runtime --lib media_ image_tools consent_proof speech_word_times`. The tests with the real
models are `real_flows_work_from_end_to_end`, `real_word_times_match_the_reference` and
`real_models_match_the_reference`; each one says in its comment which variables it needs.
