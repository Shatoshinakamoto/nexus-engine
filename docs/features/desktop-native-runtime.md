# NEXUS Desktop on the native NEXUS runtime: chat, LoRA training and chat adapters

*Added 2026-11-30 (owner request in the "Bring all new features into the desktop app" thread). Code:
`crates/nexus-proxy/src/upstream.rs`, `crates/nexus-proxy/src/routes/{chat,tags}.rs`,
`crates/nexus-runtime/src/lora_job.rs`, `crates/nexus-runtime/src/native_work.rs` (`LoraTrain`),
`crates/nexus-runtime/src/server/desktop_routes.rs`, `claude-rust/core/src/{launch,config,endpoints,describe,methods}.rs`,
`claude-ui/src/shared/{launch,config,endpoints}.ts`, `claude-ui/src/views/ModelWorkshop.tsx` (Train LoRA).*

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

## 2. How it works

```mermaid
flowchart LR
  UI[Chat / Workshop] -->|chat.start| P[nexus-proxy]
  P -->|model listed by runtime| RT[nexus-runtime /api/chat]
  P -->|other models| OL[Ollama /api/chat]
  UI -->|loraTrain (confirmed)| RT2[POST /v1/nexus/jobs/lora-train]
  RT2 --> J[native job runner: re-validate, digest, LoraTrain]
  J --> X[signed .nxu in the job folder]
  UI -->|updateInspect| I[POST /v1/nexus/updates/inspect]
  UI -->|adapterSet (confirmed)| A[POST /v1/nexus/adapters: verify then set_adapter]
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
| `POST /v1/nexus/jobs/lora-train` | `model` (models-folder name or absolute `.nexus`), `data`, `eval?` (absolute `.jsonl`), `output_name`, `rank` 1-64 (8), `alpha` 0-1024 (16), `lr` 0-1 (0.001), `steps` 1-100,000 (100), `batch` 1-64 (4), `roles[]` (all), `seed` (1), `sweep` (false), `max_resident_mb?`, `export_dtype` bf16/f16/f32, `lifetime_hours` 1-720 (168), `caps?`, `confirmed` | 202 `{job, caps}`; poll `GET /v1/nexus/jobs/:id`, result `GET /v1/nexus/jobs/:id/result` (`report`: losses, eval losses, mode, trainable parameters, `update_id`) |
| `GET /v1/nexus/adapters` | none | `{models: [{model, adapter, has_adapter}]}` for loaded models |
| `POST /v1/nexus/adapters` | `model` (models-folder name) and `job_id` or `path` (absolute `.nxu`); neither removes | `{ok, model, adapter}` |
| `POST /v1/nexus/updates/inspect` | `job_id` or `path` | signed manifest, key id, tensor count (not checked against a base) |

All four are management routes (token + local origin).

## 3. How it is secure

Threat model: a compromised page or local process tries to point chat at another host, train on or read arbitrary
files, exhaust memory, or install an adapter that changes answers without the person knowing.

| Control | Standard |
|---|---|
| The client names a model; only the two operator-configured upstreams, validated at start (HTTP(S), no credentials/query/fragment, loopback unless `NEXUS_ALLOW_REMOTE_OLLAMA=1`), can be chosen. `--runtime-url` is reserved in the desktop config. | CWE-918, OWASP API7, NIST SC-7 |
| Runtime catalog: streamed size cap, entry cap, printable bounded names, short timeout, offline switch honoured; a failing runtime falls back to Ollama. | CWE-20, CWE-400, CWE-770, NIST SC-5 |
| Training and adapter install are sensitive actions: native confirmation bound to the exact request, audit entry; the runtime also needs `confirmed: true`. | NIST AC-3, AU-2, UNX-SR-24 |
| Paths: models resolve inside the models folder (canonicalised) or as absolute regular `.nexus` files; data `.jsonl`, updates `.nxu`; no `..`, no links, size caps; the runner re-validates and re-hashes every input against its declared digest. | CWE-22, CWE-59, CWE-345 |
| Bounded work: every number range-checked before any file is read; memory budget checked before weights are dequantised (refused when even one layer does not fit); stop hook (cancel, 24 h wall cap) polled between steps; growth limits and free-disk floor apply. | CWE-400, CWE-770 |
| The update is signed with the node's own key, must pass the node's own verifier before it is written, and is verified again (signature, validity window, base digest, norm cap) against the exact base before an adapter is installed. | CWE-345, CWE-347 |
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

Command-line equivalent: `nexus-runtime train-lora --model m.nexus --data train.jsonl --out a.nxu` and
`nexus-runtime run --model m.nexus --adapter a.nxu`.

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

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Runtime models missing in Chat | The runtime service is off or was disabled when the proxy started; start it and restart the proxy. |
| "LoRA training and adapters need a .nexus model" | Convert the model with Output ".nexus" first. |
| "data file: input path must be absolute" | Give the full path of the `.jsonl`. |
| Browse folder… shows an empty list and a typed path does nothing | Older builds opened the GTK chooser in "Recent"; it now opens in your home folder. Type the path after Ctrl+L. |
| Job fails with `norm_too_large` | Lower the learning rate or the number of steps. |
| "Held" after training | The held-out loss got worse; use more data, fewer steps or a lower rate. |
| "one layer plus the LM head needs about N MiB" | The memory budget is below one layer; raise it. |

## 8. Test evidence

- Unit tests: `upstream.rs` (catalog sanitising, merge), `routes/chat.rs` (per-model routing), `routes/tags.rs`
  (merged catalog, Ollama outage), `lora_job.rs` (ranges, no overwrite), `desktop_routes.rs` (model references),
  `claude-rust/core/src/launch.rs` (flag only with the runtime enabled, reserved).
- End-to-end: `crates/nexus-runtime/tests/desktop_routes.rs` starts `nexus-runtime serve` on a synthetic `.nexus`,
  trains over HTTP, inspects, installs, chats, removes.
- Evidence: [`2026-11-30_121007Z_claude-ui_bf92461`](../../HistoryTest/runs/2026-11-30_121007Z_claude-ui_bf92461/RUN.md) (193 passed), [`2026-11-30_121016Z_claude-rust_bf92461`](../../HistoryTest/runs/2026-11-30_121016Z_claude-rust_bf92461/RUN.md) (183 passed), [`2026-11-30_121021Z_proxy_bf92461`](../../HistoryTest/runs/2026-11-30_121021Z_proxy_bf92461/RUN.md) (62 passed), [`2026-11-30_121039Z_runtime_bf92461`](../../HistoryTest/runs/2026-11-30_121039Z_runtime_bf92461/RUN.md) (727 passed, incl. the HTTP end-to-end test). Real-window click-through on the native runtime with Qwen2.5 0.5B (no Ollama): [`2026-11-30_123103Z_desktop-native_c020320`](../../HistoryTest/runs/2026-11-30_123103Z_desktop-native_c020320/RUN.md) (6 of 6 passed: Browse folder, Convert, Chat, Train LoRA + adapter in chat, Merge, view tour). Runs 1-6 before it (`2026-11-30_123054Z_desktop-native_c020320` to `-6`) failed: run 1 found the folder dialog bug fixed in `dialog.rs`; runs 2-6 were harness selector faults.
