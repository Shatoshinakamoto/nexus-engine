# Adapter generations: kept updates applied when a model loads

Roadmap row **NT-05** of [`NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md); design section 7
(reversible generations) of [`network-training-design.md`](../architecture/network-training-design.md). Extended by rows
**CSH-60** (every served model) and **CSH-48** (adapters from the community) of the
[community sharing hub plan](../roadmap/COMMUNITY-SHARING-HUB-PLAN.md). Code:
`crates/nexus-runtime/src/adapter_generations.rs`, `served_model.rs`, `server.rs` (`apply_enabled_generation`),
`server/desktop_routes.rs` (routes). Command: [`commands/generations.md`](../commands/generations.md). Store
format: [`files/adapter-generations-store.md`](../files/adapter-generations-store.md).

## 1. Overview

Training produces signed `.nxu` updates (LoRA deltas). Before this, a server could use one only until it restarted
(`POST /v1/nexus/adapters` is in memory). Adapter generations make that lasting and reversible:

- Each model the runtime serves can keep a list of verified updates, its **generations**, in the models folder: a
  `.nexus`, `.nxm` or `.dbrt` file, and a GGUF, safetensors, llamafile, Ollama or LM Studio model that is loaded directly.
- One generation can be **enabled**. `serve` applies it every time it loads the model, after checking it again.
- Generations are linked into a **provenance chain** through the signed `parent` field of each update.
- Generations can be enabled, disabled and deleted at any time. The model file is never written, so turning a
  generation off gives back the exact original model.

## 2. How it works

```mermaid
flowchart TB
  U[.nxu from a training job,<br/>a file, passive training,<br/>a network round or a<br/>community adapter] --> V{full verify against<br/>this exact model file}
  V -- refused --> R[error with the reason code]
  V -- ok --> C{caps: 64 per model,<br/>growth storage cap,<br/>free-space floor}
  C -- ok --> S[(models/.nexus-generations/&lt;hash of name&gt;/<br/>index.json + gen-&lt;id&gt;.nxu)]
  S --> E[enable one]
  L[serve loads the model] --> X{enabled generation?}
  X -- no --> P[plain model]
  X -- yes --> H{model hash = recorded base hash<br/>file hash = update id<br/>full verify again}
  H -- ok --> A[adapter applied]
  H -- any refusal --> P
```

1. **Add.** The update is checked by the full `.nxu` verifier against the model file (signature, base digest, tensor
   set, allowed targets, shapes, values, norm cap). The model's first generation records the model file's SHA-256;
   every later one must be for the same file. The verified bytes are copied into the store as
   `gen-<first 16 hex of the id>.nxu`.
2. **Enable.** One generation is marked enabled in `index.json`. Only one applies at a time.
3. **Load.** When `serve` loads a model, it looks for the model's index. If a generation is enabled, it:
   hashes the model file and compares it with the recorded base hash; hashes the stored copy and compares it with the
   update id; then runs the full verifier again. If all pass, the adapter is applied. Any failure leaves the plain
   model in use and records the reason (`base_changed`, `hash_mismatch`, a verifier code).
4. **Validity time.** A network update expires after at most 30 days. A stored generation is re-verified at the moment
   it was added, so it keeps working after that window while its bytes stay pinned by hash. The signature, base and
   value checks still run in full.
5. **Delete.** The enabled generation and a generation that another stored one names as its parent cannot be deleted
   (disable, or delete the child, first). The index is saved before the file is removed. Listing, turning off and
   deleting work without the model, so the generations of a model that was removed can still be cleaned up.
6. **Which file is meant.** The name is looked up the way a chat request does it (`served_model.rs`): a container in the
   models folder first, then the runtime's own list of directly loadable models. The hash covers every byte: for one file
   it is the file's own SHA-256, for a model of several files one digest over all of them. For directly loaded models it
   is remembered with the size and change time of each file, so a large model is read once.
7. **An adapter from the community** (CSH-48). `nexus share use` and the desktop's **Use** button write a shared LoRA
   adapter again as a signed update for the exact model file and add it here with a mark (`hub`): the address of the
   item, the limit it was checked with, its strongest change and the generation that was enabled before it. An item is on
   a model once. **Stop using** enables the earlier generation again and deletes this one. The full story is in
   [community-sharing-hub.md](./community-sharing-hub.md), section 4g.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A forged or altered update changes the model's answers | Full signature and base-binding verification before storing and again before applying | CWE-345, CWE-347, NIST SI-7 |
| The stored copy is changed on disk after it was checked | The file must hash to its update id on every load; a mismatch is refused | CWE-353, CWE-494, NIST SI-7 |
| The model file is replaced, so the adapter no longer fits it | The model file hash must equal the one recorded with the first generation (`base_changed`) | CWE-345 |
| A refused generation leaves an older adapter active | On refusal the engine's adapter is removed: the plain model answers | Fail closed, CWE-636 |
| A model name or update id selects a path | Names go through the server's model-name check; folders are a hash of the name; file names are derived from the id and checked on every read; links are refused | CWE-22, CWE-59 |
| A hand-edited index | Unknown keys refused, every field checked (hex ids, file names, enabled id in the list, 64 entries at most, 1 MiB at most) | CWE-20 |
| The store fills the disk | 64 generations per model, the growth storage cap (`max_storage_bytes`) and the free-space floor | CWE-400, NIST SC-5 |
| Anyone on the network changes which adapter is used | The POST and GET routes need the management token | CWE-306, NIST AC-3 |
| Logs leak paths or secrets | Load messages name only the validated model and a fixed reason code | CWE-532, NIST AU-9 |
| A strong adapter from a stranger distorts a model unnoticed | An update may change a layer by at most 5 percent. Only an adapter that a person chose by hand may go up to 50 percent, and its strongest change is stored and shown; the limit cannot be raised by editing the index | CWE-15, CWE-345 |
| Someone else's adapter is sent out as this computer's own training | It is signed here, so the training loop goes by its mark: a generation with `hub` is never offered to the network | CWE-345 |
| A huge adapter exhausts memory or time | At most rank 64 and 256 MiB; rank 128 and 512 MiB for an adapter chosen by hand; at most four checking threads with 512 MiB of decoded weights together | CWE-400, NIST SC-5 |
| Two requests change the list of one model at the same time | One change at a time inside the runtime | CWE-362 |

## 4. How to use it

Command line (the server does not need to run):

```bash
nexus-runtime generations --models-dir ./models add tiny ./out/lora.nxu --enable
nexus-runtime generations --models-dir ./models list
nexus-runtime serve --models-dir ./models        # tiny now answers with the enabled generation
```

`tiny` can be `tiny.nexus` as well as `tiny.gguf`. Models from other places go by the name the runtime serves them under,
for example `ollama--qwen2.5--0.5b` or `lmstudio--publisher__repo__file.gguf`.

HTTP (management token required):

```bash
# Store the output of a finished training job and enable it now.
curl -s -X POST http://127.0.0.1:11436/v1/nexus/adapters/generations \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"model":"tiny","action":"add","job_id":"<job id>","enable":true}'

# Switch to another generation, trace where it came from, turn generations off, delete one.
curl ... -d '{"model":"tiny","action":"enable","update_id":"3f9a1c2e"}'
curl ... -d '{"model":"tiny","action":"chain","update_id":"3f9a1c2e"}'
curl ... -d '{"model":"tiny","action":"disable"}'
curl ... -d '{"model":"tiny","action":"delete","update_id":"3f9a1c2e"}'

# Every model's generations, the enabled one, the last load result and the adapter in use.
curl -s http://127.0.0.1:11436/v1/nexus/adapters/generations -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN"
```

| Action | Fields | Result |
|---|---|---|
| `add` | `job_id` or `path`, optional `enable` | `generation`, `status` (`applied <id>` or `refused: <code>` when enabled) |
| `enable` | `update_id` (full or a unique prefix of 8+ hex) | `status` |
| `disable` | | Removes the adapter if it is the enabled generation's |
| `delete` | `update_id` | `deleted` |
| `chain` | `update_id` | `chain`: newest first, `present: false` for a parent not stored here |

`POST /v1/nexus/adapters` still installs an adapter for the running server only. Generations are the lasting way.

## 5. Dependencies

No new crate. Uses the crate's `nxu` verifier, `lora_overlay`, `growth_limits`, and `serde` / `serde_json`, already
pinned. CVE status: no new dependency to check.

## 6. Limitations and known risks

- NXDB model folders have no generations: they are put together from partitions, so there is no fixed file to bind an
  adapter to. An `.nxm` v2 file needs weights for text generation inside.
- An index with a generation from the community has a field that builds before 2026-12-22 do not know. They refuse the
  whole index of that model and serve the plain model; the files stay as they are.
- One generation applies at a time. Several per-request adapters are the adapter library's job (RCR-5).
- Loading a model with an enabled generation hashes the whole model file (a few seconds per 10 GB). Models with no
  enabled generation are not hashed.
- Passive training of small MLP models keeps its own generations in its state folder
  ([passive-training.md](passive-training.md)). They are not served by `serve`.
- Anyone who can write the models folder can also replace the model; the checks catch accidental and partial
  changes, not an attacker who owns the machine.
- `nexus-runtime run` does not apply generations; use `run --adapter` there.

## 7. Troubleshooting

| Message / status | Meaning | Fix |
|---|---|---|
| `refused: base_changed` | The model file is not the one its generations were made for | Restore the original file, or delete the generations and add new ones made for this file. For an adapter from the community choose **Use** again |
| `refused: hash_mismatch` | The stored copy was changed | Delete it and add the update again from its source |
| `refused: generation_unreadable` | The stored copy is missing or too large | Same as above |
| `the model file changed since its first generation was added` | Adding an update for a different version of the model | As for `base_changed` |
| `that generation is enabled; disable it first` | Delete refused | Disable or enable another one first |
| `another generation was trained from this one` | Delete refused to keep the chain whole | Delete the child first |
| `growth refused: ...` | Storage cap or free-space floor | Delete old generations or change the growth limits |
| `adapters are not available for NXDB model folders` | The name belongs to an NXDB model folder | Use the model in another format |
| `that model is not in the models folder` | The runtime serves no model of that name | Take the name from the model list; for a model of Ollama or LM Studio the served name differs from the name in that app |

## 8. Test evidence

- [`2026-12-01_104427Z_generations_e620ac2`](../../HistoryTest/runs/2026-12-01_104427Z_generations_e620ac2/RUN.md):
  3 unit tests (add, enable, chain, delete rules, hash pin, changed base, hand-edited index, unsafe names, caps) and 2
  integration tests on a compiled `.nexus` model. A restarted server applies the enabled generation with no install
  call. A flipped byte in the stored copy is refused and the plain model answers. The model file's hash is unchanged
  at the end. The CLI covers add, list, chain, enable, disable and delete. All passed.
- [`2026-12-01_104701Z_runtime_e620ac2`](../../HistoryTest/runs/2026-12-01_104701Z_runtime_e620ac2/RUN.md): all
  `nexus-runtime` lib and bin tests, plus `desktop_routes`, `cube_adapters`, `runtime_integration` and
  `adapter_generations_http`. 891 passed, 6 ignored.
- [`2026-12-01_105156Z_generations_ae1388a`](../../HistoryTest/runs/2026-12-01_105156Z_generations_ae1388a/RUN.md): the
  generations tests plus `cube_adapters` and `desktop_routes`, re-run after merging main (which changed adapter code
  for RCR-5 part 3). All passed.
