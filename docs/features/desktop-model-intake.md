# NEXUS Desktop: model intake (drag and drop, Browse files, Browse folder) and real chat pictures

*Added 2026-11-30 (owner request in the "Bring all new features into the desktop app" thread). Code:
`claude-rust/core/src/model_intake.rs`, `claude-rust/core/src/models.rs`, `claude-rust/src-tauri/src/window.rs`,
`claude-rust/src-tauri/src/dialog.rs`, `claude-ui/src/components/ModelIntake.tsx`,
`claude-ui/src/views/ModelWorkshop.tsx`, `claude-ui/src/lib/images.ts`, `claude-rust/core/src/chat.rs`,
`crates/nexus-proxy/src/server.rs`.*

## 1. Overview

The Model Workshop's **Convert**, **Merge** and **Fuse** pages now take models from three places besides the
detected-models list:

- **Drag and drop** of model files *and folders* onto the app window. A folder is searched recursively.
- **Browse files…**: the operating system's own file dialog, several files at once.
- **Browse folder…**: the operating system's own folder dialog; the folder is searched recursively.

Other changes in the same step:

- **Merge** and **Fuse** are separate pages. Merge takes two models (and a base for TIES or DARE) and has one mix
  slider; Fuse takes two to eight models with a weight each. Both run the runtime's real fuse job.
- **Convert** keeps a queue: drop a folder of models and press *Convert N models*; the runtime converts them one
  after another (it runs one conversion at a time). It can now write a **`.nexus`** model, the format the native
  NEXUS runtime runs in chat, vision, embeddings and LoRA training, as well as a `.nxm` v2 file (one model with a SHA-256
  checksum for each part, not signed; it also runs in the runtime) and (2026-12-07)
  the **`.dbrt`** database-runtime container. A `.nexus`, `.nxm` or `.dbrt` model dropped here is repacked into the
  chosen other format with its weights unchanged ([`dbrt-container.md`](dbrt-container.md) section 4).
- **Ollama models are found.** Ollama keeps weights as extensionless `sha256-…` blobs, which the scan used to skip.
  A blob that starts with the GGUF magic is now listed, named from Ollama's manifests (`ollama · qwen2.5:0.5b`),
  and vision projector blobs are marked so they are not merged by mistake.
- **Sharded SafeTensors** folders show as one model (their `*.safetensors.index.json`), not one row per shard.
- **Chat pictures are real.** The chat's *Image* button used to send only the file names in the text. It now sends
  the picture itself, as a PNG scaled to at most 896 pixels, which the native runtime's vision models (Gemma 3)
  read.
- **Approvals inbox:** the window's event filter dropped the `approvals` event, so the Activity inbox did not update
  live in the real app. It is now passed through.

## 2. How it works

```mermaid
flowchart LR
  OS[OS drop event or native file dialog] -->|absolute paths| R[claude-rust: window.rs / dialog.rs]
  R --> I[core model_intake::intake_paths]
  I -->|folder| W[models::scan_models walker: no linked folders, bounded]
  I -->|file| F[format_of allow-list or Ollama GGUF blob]
  W --> N[Ollama manifest names, shard collapse]
  F --> N
  N -->|drop event or models.pick answer| P["ModelIntake.tsx: accept() per page"]
  P --> Q[Convert queue / Merge / Fuse inputs]
  Q -->|modelsConvert / modelsFuse, native confirmation| RT[nexus-runtime jobs: re-validate paths, digest inputs]
```

| Piece | Role |
|---|---|
| `window.rs` | Tauri's native drop handler is on. `WindowEvent::DragDrop` gives the paths to Rust; `Enter`/`Leave` send a `drag` event (no paths) so the zone highlights; `Drop` runs the intake on a blocking thread and sends a `drop` event. |
| `dialog.rs` `pick` | GTK `FileChooserDialog` on Linux, rfd `AsyncFileDialog` (IFileOpenDialog / NSOpenPanel) on Windows and macOS. Files mode allows several files; folder mode one folder. |
| bridge `models.pick` | `{ mode: "files" \| "folder" }`. Opens the dialog, then the same intake; answers `{ ok, cancelled?, models, skipped, truncated }`. |
| `model_intake::intake_paths` | At most 64 items; each must be absolute and free of control characters. Links are refused. Folders go through the scan walker; files through the type allow-list. At most 512 models are returned; every refusal is a `skipped` row with a reason. |
| `ModelIntake.tsx` | Drop zone + Browse buttons. Filters by what the page can use (`acceptConvertInput`, `acceptMergeInput`) and lists the rest with the reason. |
| `lib/images.ts` | Decodes a chosen picture with the browser's decoder, scales it to 896 px, re-encodes it as PNG (dropping EXIF), base64. |
| `core/chat.rs` | Accepts `images` on user messages only: at most 8, strict base64, PNG signature, 6 MiB in all. |
| `nexus-proxy` | `/api/chat` and `/v1/chat/completions` accept bodies up to 24 MiB (other routes keep axum's 2 MB default). |

Allowed model types: `.gguf`, `.safetensors`, `.safetensors.index.json`, `.nxm`, `.nexus`, `.dbrt`, `.onnx`, `.pt`, `.pth`,
`pytorch_model*.bin`, `.npy`, `.npz`, and Ollama blobs (`sha256-<64 hex>`) that start with `GGUF`. Per page:
Convert takes GGUF, SafeTensors and PyTorch, and repacks `.nexus` / `.nxm` / `.dbrt`; Merge and Fuse take GGUF and SafeTensors (the runtime's fuse engine).

## 3. How it is secure

Threat model: a drop or a dialog can hand the app links, devices, huge folder trees, files of the wrong type, or a
compromised page could try to use the new paths. Pictures are untrusted bytes.

| Control | Standard |
|---|---|
| The page never chooses dropped or picked paths: they come from the OS event or dialog to Rust, which validates them before the page sees the result. | CWE-22, OWASP ASVS V12.3 |
| Type allow-list (extensions, plus the GGUF magic for extensionless Ollama blobs); everything else is skipped with a reason. | CWE-434, deny by default |
| No symlink escapes: a dropped link is refused; inside a folder linked folders are not entered and a linked file counts only when its real path stays inside that folder. | CWE-59, CWE-61 |
| Bounded work: 64 items, depth 6, 20,000 entries, 10 s per folder, 512 results; Ollama manifests at most 4,000 files of 256 KiB, parsed as JSON data only; the GGUF check reads 4 bytes. | CWE-400, CWE-770 |
| Nothing is copied, moved or executed; the runtime re-validates every path (absolute, no `..`, no link, allowed suffix) and digests inputs before a job reads them. | CWE-20 defence in depth, NIST SI-10 |
| Convert, Merge and Fuse jobs stay sensitive actions: native confirmation and an activity-log entry. | NIST AC-3, AU-2 |
| Chat pictures: re-encoded by the browser (metadata dropped), PNG signature and strict base64 checked in Rust, count and size capped at every hop (window 8 MiB message, 6 MiB pictures, proxy 24 MiB chat body, runtime 8 pictures / 10 MiB each). | CWE-20, CWE-400, CWE-409, CWE-359 |
| Accepted risk: with the native drop handler on, Tauri also emits its own `tauri://drag-*` events with the raw dropped paths to the page, and the page's capability may listen to events. The page does not use them; the paths are only what the person chose to drop; and `models.scan` already lets the page list model files in a folder. Recorded in `docs/SECURITY-LOG.md`. | CWE-200 (accepted) |

## 4. How to use it

1. Start NEXUS Desktop and the runtime (Home, or Settings › Services).
2. Open **Models › Model Workshop** and pick **Convert**, **Merge** or **Fuse**.
3. Drop files or folders anywhere on the window (the zone highlights), or press **Browse files…** / **Browse
   folder…**. The zone reports how many models were added and lists what was left out and why.
4. Convert: choose **Output** (`.nexus` to run the model in NEXUS chat, `.nxm v2 (one model)`, `.dbrt database runtime`) and **Quantisation**,
   then **Convert N models**. Each job asks for confirmation; the queue shows each model's state.
5. Merge: tick two models, set the mix slider (SLERP or linear), or pick a base for TIES / DARE; **Merge models**.
   Fuse: tick 2-8 models and set their weights; **Fuse models**. A finished result can be converted to `.nexus`
   with one click.
6. Chat with a vision model (for example a converted Gemma 3 4B with its projector): press **Image**, choose up to
   four pictures, type the question, **Send**.

## 5. Dependencies

No new crates or npm packages. Uses `gtk 0.18.2` (Linux, already pinned for the confirmation dialog), `rfd 0.18.0`
(Windows, macOS, already pinned), `tauri 2.12.7`, `axum` (proxy, `DefaultBodyLimit`), `serde_json`. Covered by the
existing `cargo audit` / `npm audit` records in `docs/SECURITY-LOG.md`; no version changed.

## 6. Limitations and known risks

- A drop is broadcast to the open Workshop page; dropping while another view is open does nothing visible.
- Merge and Fuse need models of one architecture and shape; the runtime refuses others with a reason after the job
  starts.
- The runtime runs one conversion at a time, so a queue of large models takes a while; jobs can be cancelled from
  the runtime's job list.
- Ollama names come from local manifests; a blob without a manifest is shown by its digest.
- Chat pictures are PNG at 896 px; very detailed pictures lose detail. Only models converted with their vision
  encoder (Gemma 3 so far) can read them; other models get the text.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "Links are not followed; drop the real file or folder." | You dropped a shortcut or symlink. Drop the real file. |
| "Not a model file type." | The file's type is not on the allow-list (section 2). |
| "No model files in this folder." | Nothing allow-listed within six levels; drop a deeper folder. |
| "The search stopped at its limit" | The folder had more than 20,000 entries or took more than 10 s; drop a smaller folder. |
| Browse buttons do nothing | The platform has no native dialog available (for example a headless session). |
| "pictures must be PNG" | Only reachable from a custom client; the app converts pictures before sending. |

## 8. Test evidence

- Unit tests: `claude-rust/core/src/model_intake.rs` (recursive folders, allow-list, Ollama blob magic and manifest
  names, shard collapse, symlink escapes, item cap), `claude-rust/core/src/chat.rs` (picture validation),
  `claude-ui/tests/views-bridge.test.ts` (new method and events).
- [`2026-11-30_113229Z_claude-ui_dbfc23b`](../../HistoryTest/runs/2026-11-30_113229Z_claude-ui_dbfc23b/RUN.md): claude-ui, 193 passed.
- [`2026-11-30_113243Z_claude-rust_dbfc23b`](../../HistoryTest/runs/2026-11-30_113243Z_claude-rust_dbfc23b/RUN.md): claude-rust core + shell, 197 passed.
- [`2026-11-30_113252Z_proxy_dbfc23b`](../../HistoryTest/runs/2026-11-30_113252Z_proxy_dbfc23b/RUN.md): nexus-proxy, 58 passed.
- The real-window click-through with real models on the native runtime (cloud and the owner's PC) is recorded with
  the next desktop PR.
