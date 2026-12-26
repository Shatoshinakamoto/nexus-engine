# NEXUS Desktop on the native NEXUS runtime: chat, LoRA training, adapters, growth, passive training, `.nxu` tools and memory budget

*Added 2026-11-30 (owner request in the "Bring all new features into the desktop app" thread). Code:
`crates/nexus-proxy/src/upstream.rs`, `crates/nexus-proxy/src/routes/{chat,tags}.rs`,
`crates/nexus-runtime/src/lora_job.rs`, `crates/nexus-runtime/src/native_work.rs` (`LoraTrain`),
`crates/nexus-runtime/src/server/desktop_routes.rs`, `claude-rust/core/src/{launch,config,endpoints,describe,methods}.rs`,
`claude-ui/src/shared/{launch,config,endpoints}.ts`, `claude-ui/src/views/ModelWorkshop.tsx` (Train LoRA).
Extended the same day with model growth (`NativeWork::Grow`, `POST /v1/nexus/grow/scan`, `POST /v1/nexus/jobs/grow`,
`claude-ui/src/lib/growPlan.ts`, Workshop "Grow"), the "Passive training" Workshop step and the runtime memory budget
in Settings (`claude-ui/src/lib/runtimeLoad.ts`). Then with the `.nxu` tools: verify an update against a model
(`POST /v1/nexus/updates/verify`) and combine updates (`NativeWork::Aggregate`, `POST /v1/nexus/jobs/aggregate`,
`crates/nexus-runtime/src/aggregate_job.rs` shared with `update aggregate`, `claude-ui/src/lib/nxuTools.ts`, Workshop
"Updates (.nxu)").*

## 1. Overview

Before this change the desktop app could convert models to `.nexus` but could not *use* the native runtime the way
the command line can:

- **Chat** only reached Ollama: the proxy had one upstream (`--ollama-url`), so models served by the native runtime
  never appeared in Chat.
- **LoRA training** (`nexus-runtime train-lora`, NRT-9/NRT-10), **adapters** (`run --adapter`) and **`.nxu`
  inspection** (`update inspect`) were command-line only.

Now:

- The proxy has an optional second upstream, the native runtime (`--runtime-url`). Chat, generate and model details
  for a model the runtime lists go to the runtime; every other model still goes to Ollama. The desktop app passes the
  flag whenever its runtime service is enabled, so runtime models show up in Chat next to Ollama's.
- **Models › Model Workshop › Train LoRA** runs native LoRA training as a runtime job with every option of the
  command: rank, alpha, learning rate, steps, batch, which projections, slice-swept training, a memory budget,
  export precision and update lifetime, plus optional held-out data. The job can be watched and cancelled.
- The signed `.nxu` result can be **inspected** and **installed as the model's chat adapter** (and removed).
- **Model Workshop › Grow** does what `nexus-runtime grow-scan` and `grow` do: scan the models folder (plus any
  folders you name, Ollama and LM Studio) for models that can grow together, then grow one by **depth** (layer
  ranges, with a one-click depth up-scaling recipe), **widen** (weighted FFN sources) or **MoE** (experts, experts per
  token). The grow runs as a runtime job under your growth limits; the grown `.gguf` lands in the models folder,
  ready for Convert.
- **Model Workshop › Passive training** shows the background trainer (scheduler on or off, idle time, policy) and
  each listed model's runs and kept generations, and turns a listed model on or off.
- **Model Workshop › Updates (.nxu)** does what `nexus-runtime update verify`, `update inspect` and `update aggregate`
  do for `.nexus` models: check a signed update against the model (every verifier check, nothing installed), read its
  signed manifest, and combine updates received from others (an inbox folder and/or listed files, plus optionally
  your own update as the trusted direction) with a robust method (trimmed mean, median or Multi-Krum) into one new
  update signed with this computer's key. The combined update installs as a chat adapter like a trained one.
- **Settings › Services › NEXUS runtime › Memory to plan model layers with** sets `nexus-runtime serve
  --ram-budget-mb`. It is a planning value: the runtime plans with it which layers should stay in memory and reports
  the plan with each model. It does not limit memory. Weights are read from the model file, and the operating system
  keeps in memory what fits, so a model larger than memory can still answer (slower). To limit what all loaded models
  use together, see [one memory budget across loaded models](model-residency-budget.md). The value is stored as one of
  the runtime's extra arguments.
- **Settings › Services › NEXUS runtime › Chats served at once** sets `nexus-runtime serve --max-sessions N`
  (1 to 64). Empty: several chats run side by side, each with its own pass over the model. With a number, up to N
  chats share each pass through the batching scheduler, so several open chats run faster in total;
  **Runtime › Sessions** shows them live (RCR-13, 2026-12-02).

## 2. How it works

```mermaid
flowchart LR
  UI[Chat / Workshop] -->|chat.start| P[nexus-proxy]
  P -->|model listed by runtime| RT[nexus-runtime /api/chat]
  P -->|other models| OL[Ollama /api/chat]
  UI -->|"loraTrain (confirmed)"| RT2[POST /v1/nexus/jobs/lora-train]
  RT2 --> J[native job runner: re-validate, digest, LoraTrain]
  J --> X[signed .nxu in the job folder]
  UI -->|updateInspect| I[POST /v1/nexus/updates/inspect]
  UI -->|"adapterSet (confirmed)"| A[POST /v1/nexus/adapters: verify then set_adapter]
```

| Piece | Role |
|---|---|
| `upstream.rs` | Reads the runtime's `/api/tags` (3 s timeout, 4 MiB, 2,048 names, cached 5 s), picks the upstream per model (`qwen` and `qwen:latest` match), merges catalogs (runtime first, entries marked `nexus_upstream`). |
| `launch.rs` / `launch.ts` | Add `--runtime-url http://127.0.0.1:<runtime port>` to the proxy while `services.runtime.enabled`; the flag is reserved. |
| `lora_job.rs` | The training steps of `train-lora` as a library function with a stop hook: range checks, memory budget first (resident or slice-swept), train, sign with the node key, self-verify, write. |
| `native_work.rs` `LoraTrain` | A native job op: inputs `.nexus` + `.jsonl` (+ held-out `.jsonl`), output `.nxu`, gate "held-out (or training) loss did not get worse by more than 5 %", production record with the data as datasets. |
| `desktop_routes.rs` | `POST /v1/nexus/jobs/lora-train` (resolve, digest, size caps, submit), `GET/POST /v1/nexus/adapters`, `POST /v1/nexus/updates/inspect`. |
| Bridge actions | `loraTrain`, `adaptersList`, `adapterSet`, `updateInspect` (runtime endpoint table, both shells, parity fixtures). |

### Runtime routes

| Route | Body | Answer |
|---|---|---|
| `POST /v1/nexus/jobs/lora-train` | `model` (models-folder name or absolute `.nexus`), `data`, `eval?` (absolute `.jsonl`), `output_name`, `rank` 1-64 (8), `alpha` 0-1024 (16), `lr` 0-1 (0.001), `steps` 1-100,000 (100), `batch` 1-64 (4), `roles[]` (all), `seed` (1), `sweep` (false), `max_resident_mb?`, `export_dtype` bf16/f16/f32, `lifetime_hours` 1-720 (168), `dp_noise?` 0.3-20 (turns on differential privacy), `dp_clip?` (0, 100] (1.0), `dp_delta?` (0, 0.001] (1e-5), `dp_max_epsilon?` 0.1-100 (8; the data's privacy budget across runs; clip, delta and budget are refused without `dp_noise`), `caps?`, `confirmed` | 202 `{job, caps}`; poll `GET /v1/nexus/jobs/:id`, result `GET /v1/nexus/jobs/:id/result` (`report`: losses, eval losses, mode, trainable parameters, `update_id`; with DP also `dp_epsilon`, `dp_delta`, `dp_sample_rate`, `dp_epsilon_total`, `dp_max_epsilon` and `dp_loss_note`: the loss values are measured on the data and are not covered by epsilon) |
| `GET /v1/nexus/adapters` | none | `{models: [{model, adapter, has_adapter}]}` for loaded models |
| `POST /v1/nexus/adapters` | `model` (models-folder name) and `job_id` or `path` (absolute `.nxu`); neither removes | `{ok, model, adapter}` |
| `POST /v1/nexus/updates/inspect` | `job_id` or `path` | signed manifest, key id, tensor count (not checked against a base) |
| `POST /v1/nexus/grow/scan` | `paths[]` (absolute, at most 64), `target_b` 0-100,000 (0), `ollama` (false), `lmstudio` (false) | `{models, groups, skipped}` as `grow-scan` prints; the models folder is always scanned (4 levels, links not followed, 4,096 files) |
| `POST /v1/nexus/jobs/grow` | `plan` (the `grow --plan` JSON; model paths absolute GGUF files or Ollama blobs), `output_name`, `max_output_gib` 1-2048 (2048), `publish` (true), `confirmed` | 202 `{job, caps}`; result `report` (parameters before and after, layers, experts, kinship, notes) and `published` |
| `GET /v1/nexus/training/passive`, `POST` `{id, enabled}`, `GET /v1/nexus/training/runs` | (existing NT-03b routes) | used by the Passive training step; since 2026-12-26 each model carries `waiting_for`, the reason why it does not train now (`null` when nothing holds it back) |
| `POST /v1/nexus/updates/verify` | `model` (models-folder name or absolute `.nexus`), `job_id` or `path` (absolute `.nxu`), `max_rel_norm` above 0 to 1 (0.05); unknown keys refused | `{ok, base_arch, max_rel_norm, update: {update_id, key_id, manifest, rel_norms}}`; 422 with the verifier's reason code |
| `POST /v1/nexus/jobs/aggregate` | `model`, `updates[]` (absolute `.nxu`, at most 256), `inbox?` (absolute folder; its `*.nxu` regular files, one level), `reference?` (absolute `.nxu`), `method` trimmed-mean/median/multi-krum, `trim` 0 to below 0.5 (0.2), `krum_f` (1), `rank` 1-64 (8), `min_updates` 3+ (3), `max_rel_norm?`, `output_name`, `confirmed`; unknown keys refused | 202 `{job, caps, skipped}` (inbox entries left out: links, folders, oversized); result `report`: method, rank, `inputs`, `counted`, contributions, `refused_files` (name + reason code), the verified output |

All of them are management routes (token + local origin). Bridge actions: `growScan`, `growStart` (sensitive),
`passiveGet`, `passiveSet` (sensitive), `passiveRuns`, `updateVerify`, `aggregateStart` (sensitive: it signs with this
computer's key).

## 3. How it is secure

Threat model: a compromised page or local process tries to point chat at another host, train on or read arbitrary
files, exhaust memory, or install an adapter that changes answers without the person knowing.

| Control | Standard |
|---|---|
| The client names a model; only the two operator-configured upstreams, validated at start (HTTP(S), no credentials/query/fragment, loopback unless `NEXUS_ALLOW_REMOTE_OLLAMA=1`, then https only), can be chosen. `--runtime-url` is reserved in the desktop config. | CWE-918, OWASP API7, NIST SC-7 |
| Runtime catalog: streamed size cap, entry cap, printable bounded names, short timeout, offline switch honoured; a failing runtime falls back to Ollama. | CWE-20, CWE-400, CWE-770, NIST SC-5 |
| Training and adapter install are sensitive actions: native confirmation bound to the exact request, audit entry; the runtime also needs `confirmed: true`. | NIST AC-3, AU-2, UNX-SR-24 |
| Paths: models resolve inside the models folder (canonicalised) or as absolute regular `.nexus` files; data `.jsonl`, updates `.nxu`; no `..`, no links, size caps; the runner re-validates and re-hashes every input against its declared digest. | CWE-22, CWE-59, CWE-345 |
| Bounded work: every number range-checked before any file is read; memory budget checked before weights are dequantised (refused when even one layer does not fit); stop hook (cancel, 24 h wall cap) polled between steps; growth limits and free-disk floor apply. | CWE-400, CWE-770 |
| The update is signed with the node's own key, must pass the node's own verifier before it is written, and is verified again (signature, validity window, base digest, norm cap) against the exact base before an adapter is installed. | CWE-345, CWE-347 |
| Grow: the plan is range-checked in the page (`growPlan.ts`) and again by the runtime before any file is read; every model is validated (regular GGUF or Ollama blob, no link, no `..`) and hashed; the job swaps the plan's paths for the runner's validated inputs; the output size is capped before writing; growth limits (parameters, storage, free-disk floor) apply inside the job; `confirmed` and a native confirmation are required. The scan only reads headers under absolute paths without `..`, does not follow links and is bounded. | CWE-20, CWE-22, CWE-59, CWE-345, CWE-400 |
| `.nxu` tools: every update is untrusted; it is read with the size cap checked first and links refused, and must pass the full verifier against the exact model (signature, validity window, body hash, base hash, shapes, norm cap) before it can count. The combination bounds how far a minority can pull the result (norm clipping, trimmed mean / median / Multi-Krum, one update per signing key). The result is signed with the node key and re-verified before it is written. The command line and the job share one code path (`aggregate_job.rs`). The norm cap cannot be raised above 1; the method is an allow-list. | CWE-20, CWE-59, CWE-345, CWE-347, CWE-400, NIST SI-7 |
| Passive training over HTTP can only turn a model that is already listed on or off; adding a model (and its file paths) stays a local command. | CWE-22, least privilege (NIST AC-6) |
| Memory budget: plain digits only, 256 MiB to 16 TiB; it is an ordinary runtime argument, not a reserved flag, so it cannot change where the service listens, and changing arguments asks for confirmation. | CWE-20 |
| Errors are fixed texts or verifier codes; no internals. | CWE-209 |

## 4. How to use it

1. Start NEXUS Desktop with the runtime (Home, or Settings › Services). Put `.nexus` models in the runtime's models
   folder (Convert with Output ".nexus" does this).
2. **Chat:** the runtime's models appear in the model list. Pick one and chat.
3. **Train:** Models › Model Workshop › **Train LoRA**. Choose the model, give the full path of a `.jsonl` file with
   lines like `{"prompt": "What is NEXUS?", "answer": "A local AI engine."}` (and optionally held-out data), set the
   options, **Start training**, confirm. Watch the job; a finished job shows the losses and whether it was kept.
4. **Inspect update** shows the signed manifest. **Use in chat** installs the adapter on that model (confirm);
   **Remove** under "Chat adapters on loaded models" takes it off.

5. **Grow:** Models › Model Workshop › **Grow**. Press **Scan** (add folders, Ollama or LM Studio if you like; set a
   target size to see how many experts reach it). Pick the method and the base. For depth, type how many layers to
   keep and press **Fill layer ranges** (24 layers and 18 kept give 36), or add ranges by hand. For MoE, **Use as MoE
   experts** on a group fills the experts. Name the output, set the disk cap, **Grow model**, confirm. The grown
   `.gguf` is placed in the models folder; convert it to `.nexus` to chat with it (train it first: a grown model
   answers like its sources until trained).
6. **Passive training:** Models › Model Workshop › **Passive training**. Add a model once on the command line
   (`nexus-runtime passive enable ID --base BASE.safetensors --dataset DATA.jsonl`); then turn it on or off here.
7. **Updates (.nxu):** Models › Model Workshop › **Updates (.nxu)**. Choose the model. To check one update, type its
   full path and press **Verify against model** (every check) or **Inspect** (signed manifest only). To combine,
   name an inbox folder and/or list `.nxu` files (one per line, at least 3 updates), optionally your own update as the
   reference, pick the method, rank and output name, **Combine updates**, confirm. The result lists how many counted
   and which files were refused and why; **Use in chat** installs it (confirm).
8. **Memory plan:** Settings › Services › NEXUS runtime › **Memory to plan model layers with (MiB)**, for example
   `8192`; empty plans with the free memory. It does not limit memory. It applies at the next runtime start.

Command-line equivalent: `nexus-runtime train-lora --model m.nexus --data train.jsonl --out a.nxu`,
`nexus-runtime run --model m.nexus --adapter a.nxu`, `nexus-runtime grow-scan`, `nexus-runtime grow --plan p.json
--out g.gguf`, `nexus-runtime update verify|inspect|aggregate`, `nexus-runtime passive`, `nexus-runtime serve --ram-budget-mb 8192`.

## 5. Dependencies

No new crates or npm packages; `reqwest`, `serde_json`, `sha2`, `candle` (trainer) are already pinned. Covered by
the existing `cargo audit` / `npm audit` records in `docs/SECURITY-LOG.md`; no version changed (2026-11-30).

## 6. Limitations and known risks

- An adapter lives in the loaded engine: it is gone after a runtime restart (install it again). One adapter per
  model; it applies to every chat with that model.
- Adapters need a model in the runtime's models folder (by name); training also accepts an absolute `.nexus` path.
- Training data is picked by typing its full path (the Browse dialogs only offer model files).
- A too-high learning rate makes a change the verifier refuses (`norm_too_large`); the job then fails with that hint.
- If the runtime and Ollama both serve a model with the same name, the runtime's copy wins.
- Grow from the desktop takes plain GGUF files and Ollama blobs; `nxm:` component sources and `--into` a `.nxm`
  composite stay command-line only (they need a component store and approved roots). MoE router initialisation from
  tokens is not offered in the page (random router only).
- Passive training: models are added on the command line; the page only turns them on or off.
- `.nxu` tools in the desktop work on `.nexus` models. `update sign` (from a safetensors adapter), `pack` / `unpack`
  (wire compression for the network) and verifying against a `.safetensors` base stay command-line only: the desktop
  makes updates by training (Train LoRA) or combining, and has no network transport yet.
- Combining needs updates from at least three different signing keys: updates you trained yourself all carry this
  computer's key, so only the newest of them counts (Sybil rule). Updates file paths are typed (the Browse dialogs only
  offer model files).
- The memory budget applies to whole-model loading in `serve`; the experimental single-tensor GPU offload of `run`
  (`--gpu-q8-tensor`) is not offered in the desktop.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Runtime models missing in Chat | The runtime service is off or was disabled when the proxy started; start it and restart the proxy. |
| "LoRA training needs a .nexus model" | Convert the model with Output ".nexus" first. A finished adapter works on every model the runtime serves ([adapter generations](./adapter-generations.md)). |
| "data file: input path must be absolute" | Give the full path of the `.jsonl`. |
| Browse folder… shows an empty list and a typed path does nothing | Older builds opened the GTK chooser in "Recent"; it now opens in your home folder. Type the path after Ctrl+L. |
| Grow refused: "a segment needs from < to" / "depth needs 1..=64 segments" | Fix the layer ranges; scan first so the layer count is known. |
| Grow refused by the growth limits | The grown model would pass your parameter or disk cap, or leave too little free space: raise the limits in Growth limits or grow less. |
| Grow: "sources must match the base" | Only models of the same architecture, width and tokenizer grow together; use a group from the scan. |
| Passive training shows no models | None is listed yet: add one with `nexus-runtime passive enable`. |
| Job fails with `norm_too_large` | Lower the learning rate or the number of steps. |
| Combine fails: "not enough updates to aggregate" | Too many inputs were refused (see `refused_files`) or came from the same key; add updates from other people or lower "fewest counted" (3 is the minimum). |
| Verify: `wrong_base` | The update was made for another model file (another conversion or quantisation); use the exact `.nexus` it names. |
| Verify: `expired` / `not_yet_valid` | The update's validity window has passed (or the clocks differ); ask for a fresh update. |
| "Held" after training | The held-out loss got worse; use more data, fewer steps or a lower rate. |
| "one layer plus the LM head needs about N MiB" | The memory budget is below one layer; raise it. |

## 8. Test evidence

- Unit tests: `upstream.rs` (catalog sanitising, merge), `routes/chat.rs` (per-model routing), `routes/tags.rs`
  (merged catalog, Ollama outage), `lora_job.rs` (ranges, no overwrite), `desktop_routes.rs` (model references),
  `claude-rust/core/src/launch.rs` (flag only with the runtime enabled, reserved).
- End-to-end: `crates/nexus-runtime/tests/desktop_routes.rs` starts `nexus-runtime serve` on a synthetic `.nexus`,
  trains over HTTP, inspects, installs, chats, removes.
- Evidence: [`2026-11-30_121007Z_claude-ui_bf92461`](../../HistoryTest/runs/2026-11-30_121007Z_claude-ui_bf92461/RUN.md) (193 passed), [`2026-11-30_121016Z_claude-rust_bf92461`](../../HistoryTest/runs/2026-11-30_121016Z_claude-rust_bf92461/RUN.md) (183 passed), [`2026-11-30_121021Z_proxy_bf92461`](../../HistoryTest/runs/2026-11-30_121021Z_proxy_bf92461/RUN.md) (62 passed), [`2026-11-30_121039Z_runtime_bf92461`](../../HistoryTest/runs/2026-11-30_121039Z_runtime_bf92461/RUN.md) (727 passed, incl. the HTTP end-to-end test). Real-window click-through on the native runtime with Qwen2.5 0.5B (no Ollama): [`2026-11-30_123103Z_desktop-native_c020320`](../../HistoryTest/runs/2026-11-30_123103Z_desktop-native_c020320/RUN.md) (6 of 6 passed: Browse folder, Convert, Chat, Train LoRA + adapter in chat, Merge, view tour). Runs 1-6 before it (`2026-11-30_123054Z_desktop-native_c020320` to `-6`) failed: run 1 found the folder dialog bug fixed in `dialog.rs`; runs 2-6 were harness selector faults.
- Grow, passive training and memory budget: [`2026-11-30_190942Z_runtime_8c84868`](../../HistoryTest/runs/2026-11-30_190942Z_runtime_8c84868/RUN.md) (31 passed, incl. `grow_scan_lists_a_model_and_a_grow_job_publishes_a_deeper_one`), [`2026-11-30_190729Z_claude-ui_8c84868`](../../HistoryTest/runs/2026-11-30_190729Z_claude-ui_8c84868/RUN.md) (198 passed), [`2026-11-30_190741Z_claude-rust_8c84868`](../../HistoryTest/runs/2026-11-30_190741Z_claude-rust_8c84868/RUN.md), and the real-window click-through [`2026-11-30_191057Z_desktop-native_8c84868`](../../HistoryTest/runs/2026-11-30_191057Z_desktop-native_8c84868/RUN.md) (7 of 7 passed: Grow made a 26-layer model from the 24-layer Qwen 0.5B and placed it in the models folder).
- `.nxu` tools: [`2026-11-30_194622Z_runtime_5e96ea5`](../../HistoryTest/runs/2026-11-30_194622Z_runtime_5e96ea5/RUN.md) (49 passed, incl. `updates_verify_against_a_model_and_an_aggregate_job_combines_them` and the aggregate regression test), [`2026-11-30_192853Z_claude-ui_8431094`](../../HistoryTest/runs/2026-11-30_192853Z_claude-ui_8431094/RUN.md) (UI suite incl. `desktop-nxu-tools.test.ts`), [`2026-11-30_192902Z_claude-rust_8431094`](../../HistoryTest/runs/2026-11-30_192902Z_claude-rust_8431094/RUN.md) (shell suite, parity fixtures), [`2026-11-30_194900Z_desktop-native_5e96ea5`](../../HistoryTest/runs/2026-11-30_194900Z_desktop-native_5e96ea5/RUN.md) (real-window click-through, 8 of 8 passed incl. Updates: Verified, Combined 3 of 4 updates, junk refused, used in chat). Earlier failing runs kept as evidence: `2026-11-30_192843Z_desktop-native_7581436` (Combine button), `2026-11-30_193445Z_desktop-native_8431094` and `2026-11-30_194618Z_desktop-native_79a46e8` (element cap, see Fixed). Regression on Linux after the Windows harness change: [`2026-11-30_195442Z_desktop-native_bd58fb6`](../../HistoryTest/runs/2026-11-30_195442Z_desktop-native_bd58fb6/RUN.md) (8 of 8). **Owner's Windows 11 PC** (WebView2, model on the A: drive): [`2026-11-30_200856Z_desktop-native_bd58fb6`](../../HistoryTest/runs/2026-11-30_200856Z_desktop-native_bd58fb6/RUN.md) (8 of 8; the Windows folder picker is not driven).
