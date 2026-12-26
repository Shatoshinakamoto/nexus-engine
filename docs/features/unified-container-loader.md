# Unified container loader (`.nexus` v1 and `.nxm` v2)

Universal `.nxm` plan task `UNX-FMT-02` (page 09 of [`docs/roadmap/universal-nxm/`](../roadmap/universal-nxm/09-roadmap-goals-and-tasks.md)), and task 1 of Stage 2 of the [consolidation plan](../track2/unified-nxm-format-consolidation-plan.md). Built 2026-11-24.

## 1. Overview

NEXUS has two model containers. `.nexus` v1 holds the text models the runtime generates from. `.nxm` v2 is the page-aligned eight-segment Micro-Cell container. Before this change, each caller looked at the file extension to decide which parser to run. A file could therefore be listed as one kind and parsed as the other, and a file with unknown content was handed to whichever parser its name suggested.

The unified loader is one entry point for both containers. It reads the first eight bytes, chooses the parser from them, and refuses anything else. Page 09 of the plan names it a prerequisite for phase `UNX-P1`, read-only inspect and tag.

## 2. How it works

```mermaid
flowchart LR
    A[path] --> B[open once, regular file only]
    B --> C{first 8 bytes}
    C -->|NEXUS\0\x01\0| D[NexusV1]
    C -->|NXM\0\x02\0\0\0| E[NxmV2]
    C -->|known family, other version| X1[refuse: Unsupported]
    C -->|anything else| X2[refuse: Format]
    D --> F{extension agrees?}
    E --> F
    F -->|.nexus/.nxm disagrees| X3[refuse: Security]
    F -->|yes or other extension| G{kind}
    G -->|NexusV1| H[NexusFile::open: header, manifest SHA-256, tensor ranges]
    G -->|NxmV2| I[size cap, bounded read from same handle, segment bounds check]
```

Components, all in `crates/nexus-ollama/src/container.rs`:

| Item | What it does |
|---|---|
| `ContainerKind` | `NexusV1` or `NxmV2`, with `as_str()` (`"nexus-v1"`, `"nxm-v2"`), `extension()` and `claimed_by_extension(path)` |
| `sniff_container_magic(bytes)` | Kind from leading bytes. Fewer than eight bytes or unknown magic: `Error::Format`. Known family, other version: `Error::Unsupported` |
| `sniff_container_file(path)` | Reads eight bytes from a regular file, sniffs, and checks the extension |
| `open_container(path, max_nxm_bytes)` | Sniffs, checks the extension, then returns `OpenedContainer::NexusV1(NexusFile)` or `OpenedContainer::NxmV2 { file_size, container }` |
| `DEFAULT_MAX_NXM_BYTES` | 64 MiB, the cap the runtime already used for `.nxm` inspection |

Callers that use it:

- `nexus-runtime` (`crates/nexus-runtime/src/server.rs`): `/nexus/models/inspect`, `/v1/nexus/format/verify`, `/api/tags`, `/nexus/models`, and the refusal of text generation from `.nxm` v2 in `get_or_load_engine`. Listings label each file by its magic. When the magic cannot be read they fall back to the extension for the label only, and opening still goes through the loader.
- `nexus-ollama inspect <file>`: a `.nexus` or `.nxm` file, or any file whose magic is one of the two, now opens through the loader. A `.nxm` file reports `"kind": "nxm"` with its superblock and segment sizes. Before this change it was handed to the safetensors reader.

The runtime still generates text only from `.nexus` v1. Running `.nxm` v2 is later work (consolidation plan Stage 2, task 2, and `UNX-CON-13`).

## 3. How it is secure

Threat model (STRIDE, short form). The asset is the process reading the model. The attacker controls the file contents and the file name in a models folder, or the model name in a request.

| Threat | Control | Reference |
|---|---|---|
| Tampering, interpretation conflict: content of one kind under the other kind's name, so listings, digests and parsers disagree | A `.nexus` or `.nxm` extension that disagrees with the magic is refused with `Error::Security`. The runtime maps it to HTTP 400 `security_error` | CWE-436, `UNX-SR-02` (page 08) |
| Malformed or unknown input reaching a parser | Exact match on two magics. Everything else is refused before a parser runs, and the error does not echo file bytes | CWE-20, NIST SP 800-53 SI-10 |
| Denial of service through a huge `.nxm` (read whole into memory) | Size checked on the open handle before reading. The read is limited with `take`, so a file that grows during the read is also refused | CWE-400, CWE-770 |
| File swapped between check and use | Magic and `.nxm` body come from one handle. `.nexus` is re-opened by `NexusFile::open`, which checks magic and manifest SHA-256 again | CWE-367 |
| FIFOs, devices or directories in the models folder | Only regular files are read (metadata from the open handle) | CWE-59, CWE-400 |
| Path traversal through the model name | Unchanged: `resolve_model_path` keeps resolving names inside `models_dir` before the loader runs | CWE-22 |
| Information disclosure in logs | `OpenedContainer`'s `Debug` prints kind and size only | CWE-532 |

No model content is executed, and no new dependency is added.

## 4. How to use it

From Rust:

```rust
use nexus_ollama::{open_container, OpenedContainer, DEFAULT_MAX_NXM_BYTES};

match open_container("models/tiny.nexus", DEFAULT_MAX_NXM_BYTES)? {
    OpenedContainer::NexusV1(nf) => println!("{} tensors", nf.manifest().tensors.len()),
    OpenedContainer::NxmV2 { file_size, container } => {
        println!("{file_size} bytes, root {}", hex::encode(container.global_merkle_root))
    }
}
```

Only the kind, without parsing:

```rust
let kind = nexus_ollama::sniff_container_file("models/cells.nxm")?; // ContainerKind::NxmV2
```

From the command line:

```
nexus-ollama inspect models/cells.nxm        # kind "nxm", superblock, segment sizes
nexus-ollama inspect models/tiny.nexus       # kind "nexus", header, manifest (unchanged)
```

Over HTTP (runtime on `127.0.0.1:11436` by default):

```
curl -s 'http://127.0.0.1:11436/nexus/models/inspect?model=cells.nxm'
```

## 5. Dependencies

No new dependencies. The loader uses the Rust standard library and this crate's existing `NexusFile` and `NxmV2Container` parsers. The test helpers use only the standard library. No CVE lookup was needed because no dependency was added or changed.

## 6. Limitations and known risks

- **Behaviour change.** A file whose `.nexus` or `.nxm` name disagrees with its content used to be opened by the parser its name suggested. That parser then failed or, for `.nxm`, may have accepted it. Now it is refused. Rename such files to match their content.
- **Other formats.** SafeTensors-NX, GGUF and safetensors are not containers of this loader. They keep their own readers. Recognising every format from the registry is task `UNX-DET-02`.
- **The `.nxm` cap.** A `.nxm` v2 file over 64 MiB cannot be inspected through the runtime. `.nxm` v2 is read whole into memory today. Streaming reads come with the v2.1 reader (`UNX-CON-*`).
- **Generation.** Text generation still needs `.nexus` v1.

## 7. Troubleshooting

| Error | Meaning and fix |
|---|---|
| `file extension .nexus does not match its nxm-v2 content` (HTTP 400 `security_error`) | The file is mislabelled. Rename it to the extension of its content |
| `unknown container magic: not a .nexus v1 or .nxm v2 file` (HTTP 422) | The file is neither container, or is damaged. Recompile it, or inspect it with the reader for its real format |
| `.nexus container with an unsupported version` | Made by a newer NEXUS. Update this build |
| `.nxm file is N bytes, over the 67108864-byte read cap` | See the cap in section 6 |
| `model path is not a regular file` | Remove the FIFO, device or folder from the models folder |

## 8. Test evidence

- Unit tests in `crates/nexus-ollama/src/container.rs` cover both magics, unknown, short and other-version magic, extension mismatch, the size cap, empty, truncated and directory input.
- Integration tests in `crates/nexus-runtime/tests/unified_loader.rs` cover a compiled `.nexus` v1 file and a `.nxm` v2 file through the loader and the HTTP routes, a disguised `.nxm` refused on inspect and on generation, and unknown magic refused.
- The golden container corpus (`crates/nexus-ollama/tests/golden_container_corpus.rs`) was unchanged and passed when this page was written. It failed from 2026-12-08 to 2026-12-19 and passes again since; what happened is on the page of the [golden files](../files/unx-registries-and-corpora.md#5-test-history-of-the-golden-container-test).
- `cargo test --workspace`, 267 passed, 0 failed, 4 skipped: [`2026-11-24_235615Z_nexus-ollama_cd91827`](../../HistoryTest/runs/2026-11-24_235615Z_nexus-ollama_cd91827/RUN.md).

## Addendum 2026-12-07: `.dbrt` (`DBRT-NX-1`)

The loaders also accept the `.dbrt` container (magic `DBRT\0\1\0\0`, kind `dbrt-nexus-v1`):
`ContainerKind::Dbrt` / `OpenedContainer::Dbrt` and `UniversalContainerKind::Dbrt` / `UniversalContainer::Dbrt`.
A `.nexus` or `.nxm` extension on `.dbrt` bytes is refused like any other name/content mismatch. See
[`dbrt-container.md`](dbrt-container.md).
