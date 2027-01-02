# Tag routes of the runtime (UNX-API-01)

## 1. Overview

The runtime (`nexus-runtime serve`) now shows the tags that the detection crate
`nexus-detect` finds for its model files. This is task `UNX-API-01` of the
[universal `.nxm` plan](../roadmap/universal-nxm/README.md), and it meets
requirement `BR-04` and parity rows `PAR-A2` and `PAR-J4` of
[page 07](../roadmap/universal-nxm/07-nexus-parity-map.md).

Every change is additive. No existing field of any response changes.

| Route | Change |
|---|---|
| `GET /nexus/models/inspect?model=<name>` | New field `tag_record`: the full, validated Tag Record ([page 03](../roadmap/universal-nxm/03-capability-and-tag-taxonomy.md)) |
| `GET /nexus/models/list` | New field `tag_summary` per model: `status` (`pending` or `ready`), plus `tasks`, `arch` and `safety_class` when ready |
| `GET /nexus/models/explain?file=<relative path>` | New route: why a file got its tags, store layout, hardware fit, refusal guidance, and `"You said"` overlay |
| `GET /nexus/models/fit?path=<relative path>&context_len=<n>` | New route: `"Will it fit?"` memory estimator across weights, KV cache, activations, and host RAM/VRAM (`DR-06`). The badge is `Fits in memory`, `Needs offload`, `Too large` or `Fit unknown`. `Fit unknown` (`verdict: "unknown"`) stands for a file of a kind NEXUS does not know, for weights of unknown size and for a computer whose memory size is unknown; `total_estimated_bytes` is then 0, except in the last case |
| `GET /nexus/models/stores` | New route: read-only discovery of local Ollama, LM Studio, and Hugging Face Hub model stores (`DR-05`) |
| `GET /nexus/models/stores` (image tools, 2026-11-26, `UNX-DET-14`) | New field `image_tool_layouts`: read-only image-store readers for ComfyUI/ComfyUI Desktop, AUTOMATIC1111/Forge, SwarmUI, Stability Matrix and InvokeAI - each store listed with roles at trust `guessed`; no file is moved |
| `POST /nexus/models/label` | New route: persist an owner-local `"You said"` display note/capability label (`UNX-SR-09`, never marked `"Verified"`) |
| `POST /api/show` (`nexus-runtime` & `nexus-proxy`) | Ollama-compatible model details with derived `capabilities` array (`completion`, `tools`, `vision`, `embedding`, `thinking`, `image`, `audio`, `speech`; `UNX-API-02`) |
| `POST /v1/nexus/format/verify` | Replaces static segment-count guesses with header/role-derived `unified_capabilities` (`UNX-INV-05`) |
| `GET /v1/nexus/taxonomy` | New route: the pinned vocabularies, capability rule ids and format ids |
| `GET`/`POST /v1/nexus/records/remote` | New routes (`UNX-DET-16`): register and list provider-declared Tag Records for models whose bytes are not on disk; every runtime list route hides them while Offline Mode is on |

## 1.1 Provider-declared remote records and offline hiding (`UNX-DET-16`, 2026-11-26)

A registry entry (a model on the Hub or another remote registry) has no bytes on
this machine, so the inspect and explain routes can never build a record for it:
their facts come from bounded header reads of local files. Instead, the runtime
keeps a bounded in-memory registry of **provider-declared** records -
`crates/nexus-runtime/src/remote_records.rs`:

- `POST /v1/nexus/records/remote` accepts a full `TagRecord` whose
  `subject.location` is exactly `remote` (a local or `upstream-local` record is
  refused here - bytes on disk go through the inspect/explain routes). The
  record is validated with `validate_record`, which enforces the provider-declared
  trust ceiling: a remote record may never carry `derived` trust on any task,
  feature or role, because no bytes were inspected and nothing is engine-proven.
  An optional `source` note is display-safe, path-free and capped at 128 bytes;
  the registry holds at most 512 entries and lives for the process lifetime only
  (`CWE-400`), so re-fetching after a restart stays the honest path.
- `GET /v1/nexus/records/remote` lists the entries while online. While Offline
  Mode (`DR-28`) is on, the list is empty and `hidden_offline` reports how many
  entries are withheld - hiding is fail-safe, not deletion.

The list routes hide remote entries the same way while Offline Mode is on:

| Route | While online | While offline |
|---|---|---|
| `GET /nexus/models/list` | `provider_declared_models` array of remote items (each marked `provider_declared: true`, `location: "remote"`) | empty array, `provider_declared_hidden_offline` set, `offline: true` |
| `GET /nexus/models/stores` | `provider_declared_records` array | empty array + hidden count |
| `GET /v1/models` | remote entries in `data` (`owned_by: "provider-declared"`) | absent from `data` + hidden count |
| `GET /api/tags` | remote entries in `models` (`provider_declared: true`) | absent from `models` + hidden count |

The extra response keys appear on `/v1/models` and `/api/tags` only when the
registry is non-empty or Offline Mode is on, so an Ollama- or OpenAI-shaped
client that never registered a remote record sees the exact old response shape.
Local items are never filtered by any of this: they are bytes on disk.

An HTTP test (`test_remote_records_offline_hiding_http`) walks the whole cycle:
register, see it on all four list routes and the registry route, flip Offline
Mode on, watch every route hide it and report the hidden count, flip Offline
Mode off and see the entry again - hidden, not deleted.

## 1.2 Image-tool store readers (`UNX-DET-14`, 2026-11-26)

`GET /nexus/models/stores` reports the image-generation stores it can recognise
from the same bounded scan it already runs - no new path input, no file is
moved, opened or renamed. `registry/unx-image-store-folders.json` carries the
folder tables verified from the primary sources (AUTOMATIC1111 and Forge
`modules/cmd_args.py`/`sd_models.py`/`sd_vae.py`/Lora `preload.py`, SwarmUI
`src/Core/Settings.cs` `PathsData`, Stability Matrix's data-directory
documentation, InvokeAI's `config_default.py`, and the ComfyUI table verified
for `UNX-TAX-09`). `nexus_detect::image_stores` validates every role against
the role registry at load time (`CWE-20`) and matches folder names exactly as
each tool creates them; when the scan root is the tool's models folder itself,
the root segment is dropped so either root choice detects the same layout.

Every role on a hit is `guessed` - a folder name suggests a role, never proves
one - and InvokeAI is listed without roles because its v4 store is
database-backed: roles live in its own record store, not in folder names.
ComfyUI's `extra_model_paths.yaml` is reported as data only; the paths it
declares are never followed outside the scanned root (`CWE-22`).

## 1.3 File headers, missing parts and Hub tags (`UNX-FMT-10`, `UNX-TAX-11`, `UNX-TAX-08`, 2026-12-26)

`GET /nexus/models/explain` has two more fields. NEXUS Desktop shows both on the model card.

| Field | When | Contents |
|---|---|---|
| `header` | whisper.cpp `.bin`, `.npy`, `.npz`, `.tflite` | `headline`, up to a dozen `facts` (`label`, `value`), and `role` when the header proves one (`asr` for Whisper). Missing when the header does not parse |
| `part_needs` | one part of a model, such as an image decoder or a vocoder | per `capability` the list `missing`. Missing when the file completes a task on its own. LoRA files have none, because the file does not say here what kind of model it belongs to |

`POST /v1/nexus/hub/lookup` returns `summary.tags`: each tag of the repository with its type (`kind`), `value` and what NEXUS
does with it (`action`, `tag`), at most 64. `summary.runs_own_code` is true when the uploader set the tag `custom_code`; that
tag is kept however many others there are. All of this is what the uploader says; NEXUS has not checked it.
An answer cached before this change shows no tags until it is fetched again.

Safety: only headers are read, through the same confined file handle as before. Sizes from a file never set a buffer size
(CWE-789), offsets are checked against the file length (CWE-125, CWE-190), names inside an archive are counted and not
shown, and all text is display-safe (CWE-79, CWE-116). Nothing is unpacked or run.

## 2. How it works

```mermaid
flowchart LR
  C[Local client] -->|file or model name| V[validate_relative]
  V --> R[ApprovedRoot = models folder]
  R --> S[sniff_file]
  S -->|gguf| G[GGUF header + tensor table]
  S -->|safetensors| T[safetensors header]
  G --> F[fingerprint]
  T --> F
  F --> O[as_rule_outcome]
  O --> B[build_record + validate]
  B --> K[(TagCache, in memory)]
  K --> I[inspect: tag_record]
  K --> L[list: tag_summary]
  K --> E[explain: everything]
```

The code is in `crates/nexus-runtime/src/tags.rs`. Here is what happens for one file:

1. The relative path is checked by an allow-list (see section 3).
2. The file is opened inside the models folder with `ApprovedRoot::open`.
3. The sniffer decides the format. Headers are parsed only for GGUF and
   safetensors. Every other format keeps only its sniff result.
4. The built-in tagger runs over the tensor table: the structural fingerprints
   plus rule pack v1 (`nexus_detect::tagger::tag`, `UNX-DET-05`). Its outcome
   feeds the Tag Record writer, which validates the record before returning it.
5. The capability checker runs on the file alone and gives a verdict per task.
6. The subject id is the SHA-256 of the whole file. Hashing reads the file
   once, so this work runs in `tokio::task::spawn_blocking`.
7. The result is cached in memory under the relative path, with the file's
   size and modification time. A changed file gets a new record. The cache
   holds at most 1,024 records and is cleared when full.

The list route reads only the cache, never the file's contents. A model shows
`pending` until inspect or explain has built its record.

The explain response has these fields:

| Field | Contents |
|---|---|
| `file` | The relative path as asked |
| `sniff` | Format, trust, safety class, extension claims, polyglot flag, findings |
| `fingerprints` | Each match: id, family, roles, tasks, features, measured properties, confidence, evidence |
| `record` | The Tag Record, same as the inspect field |
| `dropped_tags` | Tags not stored, with the reason |
| `capabilities` | One verdict per task: `complete` or `incomplete`, missing roles and reasons |

The taxonomy response has `nx_taxonomy_version`, `lists` (the fields `nx`,
`hf_tasks`, `modalities`, `tasks`, `features`, `roles`, `architectures`,
`base_groups`, `licenses`), `capability_rules` (`id` and `task`), and `formats`
(`id` and `safety_class`).

## 3. How it is secure

Threat model: a local HTTP client sends a hostile path, and a model file is
hostile. The assets are files outside the models folder and the local layout of
the machine.

| Control | Threat | Reference |
|---|---|---|
| `validate_relative` accepts 1 to 512 bytes of plain path parts. It refuses NUL, control characters, backslashes, absolute paths, and `.` or `..` parts | Path traversal | CWE-22, OWASP ASVS V12.3, NIST SI-10 |
| `ApprovedRoot::open` resolves every link and refuses a target outside the models folder. A missing file and an escaping link get the same 404 | Link following, probing for files | CWE-59, CWE-367, CWE-200 |
| Header reads use the `nexus-detect` byte budgets. The cache is bounded | Resource exhaustion | CWE-400 |
| Formats that can carry code (class S2) are sniffed only, never parsed. Nothing in a file is run | Code execution | UNX-SR-01, CWE-502 |
| Records hold only display-safe text. The display name is the file name, never the folder. Errors are fixed messages with no path or OS text | Information exposure | CWE-200, CWE-209, CWE-532, UNX-SR-10, UNX-SR-11 |
| All four routes are read-only and keep the runtime's loopback default | Unwanted change, remote access | NIST AC-6, SC-7 |
| `subject.id` is SHA-256 | Weak hash | FIPS 180-4, NIST SP 800-131A |

## 4. How to use it

Start the runtime with a models folder, then call the routes:

```bash
nexus-runtime serve --models-dir ./models
# The pinned vocabularies, for offline display and validation:
curl -s http://127.0.0.1:11436/v1/nexus/taxonomy | jq '.lists.tasks | length'
# Inspect a model; the old fields plus tag_record:
curl -s 'http://127.0.0.1:11436/nexus/models/inspect?model=tiny' | jq '.tag_record.tasks'
# Explain any file in the models folder, such as a GGUF or safetensors file:
curl -s 'http://127.0.0.1:11436/nexus/models/explain?file=llama.safetensors' | jq '.fingerprints[].id'
# Will it fit? This route calls the file "path", not "file" (context_len is optional):
curl -s 'http://127.0.0.1:11436/nexus/models/fit?path=llama.safetensors&context_len=8192' | jq
# The list now has a summary per model:
curl -s http://127.0.0.1:11436/nexus/models/list | jq '.models[] | {name, tag_summary}'
```

Error answers use the runtime's usual shape, `{"error": {"type", "message"}}`:

| Status | `type` | When |
|---|---|---|
| 400 | `security_error` | The path failed the allow-list |
| 404 | `model_not_found` | The file is missing, not a regular file, or outside the models folder |
| 422 | `model_format_error` | A header could not be read within the limits |
| 500 | `internal_error` | The record failed validation (a bug in this build) |

On inspect, a failure to build the record does not fail the request. Instead,
`tag_record` becomes `{"error": "<fixed message>"}`.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `nexus-detect` | workspace crate | Detection and Tag Records | Internal crate; adds no third-party crate |

No new third-party dependency was added. `Cargo.lock` gains only the internal
edge from `nexus-runtime` to `nexus-detect`.

## 6. Limitations and known risks

- `.nexus` v1 and `.nxm` v2 files have no tensor table that the fingerprints
  read yet. Their records give the format, size and digest, but usually no
  task. The declared manifest family is not yet mapped to tags. That is follow-up
  work, together with `UNX-TAX-06`.
- The first inspect or explain of a large file hashes the whole file, which can
  take seconds for a multi-gigabyte model. Later calls use the cache until the
  file changes.
- The cache is in memory only and is lost on restart. The on-disk
  `RecordCache` of `nexus-detect` is not wired in yet.
- Size and modification time decide whether a cached record is still current.
  A file rewritten with the same size and time would keep its old record until
  the runtime restarts.
- Capability verdicts cover one file on its own. Kits made of several files
  (an image model plus its autoencoder and text encoder) need the group view,
  which is planned for later work.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `tag_summary.status` stays `pending` | No inspect or explain has run for that file since start. Call inspect once |
| 400 `security_error` on explain | The path is absolute, has `..`, `.` or a backslash, or is longer than 512 bytes. Send a plain relative path |
| 404 for a file you can see | The file is a link to somewhere outside the models folder, or not a regular file |
| 422 on explain | The GGUF or safetensors header is malformed or over the limits; the sniff result alone is in `/nexus/models/inspect` only for `.nexus`/`.nxm` |
| `tasks` empty for a `.nexus` file | See section 6: native containers are not fingerprinted yet |

## 8. Test evidence

- Unit tests in `crates/nexus-runtime/src/tags.rs` (3): the path allow-list,
  that error messages carry no detail, and that the taxonomy is complete.
- Live HTTP test `crates/nexus-runtime/tests/tag_routes.rs`: the taxonomy route;
  list before and after inspect (`pending`, then `ready`); inspect keeps its old
  fields and adds a valid record; explain on a Llama-style safetensors file
  gives `text.decoder.transformers` and `text-generation`; explain on GGUF;
  traversal, absolute, backslash, empty and `./` paths give 400; a missing file
  and an escaping link both give 404; no response contains the scratch folder's
  path.
- `cargo test --workspace`, 334 passed, 0 failed, 4 skipped:
  [`2026-11-25_005508Z_runtime-tags_142c80a`](../../HistoryTest/runs/2026-11-25_005508Z_runtime-tags_142c80a/RUN.md).
