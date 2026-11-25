# nexus-detect: safe acquisition and format sniffing

Universal `.nxm` plan, phase `UNX-P1` (read-only inspect and tag). This crate does tasks `UNX-DET-01` (safe acquisition) and `UNX-DET-02` (sniffer with mismatch and polyglot detection) from page 09 of [`docs/roadmap/universal-nxm/`](../roadmap/universal-nxm/09-roadmap-goals-and-tasks.md). They are stages 0 and 1 of the detection pipeline on [page 04](../roadmap/universal-nxm/04-automatic-detection-and-tagging.md). Built 2026-11-25.

## 1. Overview

Before NEXUS can tag a model, it has to find model files without reading anything it should not read. It then has to say what each file really is. This crate does both, and it is read-only:

- **Acquire** (`nexus_detect::acquire`). Lists and opens files only inside a folder the user approved. It follows a link only when the link's target stays inside that folder, and it applies caps and time limits.
- **Sniff** (`nexus_detect::sniff`). Identifies a file from its bytes using the format registry [`registry/unx-formats.json`](../../registry/unx-formats.json). It flags two problems: a renamed file (the extension claims one format, the bytes show another) and a polyglot (a file valid as more than one format).

Nothing in this crate executes, imports, unpickles, decompresses or extracts model content. It is a library. The runtime and the desktop will call it in later tasks (`UNX-DET-07`, `UNX-API-01`, `UNX-DSK-01`).

## 2. How it works

```mermaid
flowchart TD
  R[ApprovedRoot::new folder] --> S[scan_root: iterative walk, sorted]
  S -->|regular files| L[files: relative path, size]
  S -->|escaping or broken links, FIFOs, loops, too deep| K[skipped: reason]
  L --> O[ApprovedRoot::open: resolve, check, open, check the handle]
  O --> F[sniff_file]
  F --> M1[every fixed signature in the registry]
  F --> M2[framed JSON header: safetensors, SafeTensors-NX]
  F --> M3[ZIP end record from the end: central directory + local headers]
  F --> M4[tar headers at 257 ustar]
  F --> M5[HDF5 at 0, 512, 1024, ... doubling]
  F --> M6[bytes a .nexus / .nxm does not account for]
  M1 & M2 & M3 & M4 & M5 & M6 --> D[decide: format, trust, safety class, findings]
```

| Module | Role |
|---|---|
| `acquire` | `Limits`, `ApprovedRoot` (`new`, `open`), `scan_root`, `ScanReport` with `files`, `skipped`, `truncated` and `timed_out` |
| `registry` | `FormatRegistry::builtin()` (compiled in from `registry/unx-formats.json`) and `FormatRegistry::from_json`. Entries are validated: schema version, count, unique ids, hex, magic length, offset |
| `sniff` | `sniff_file` and `sniff_reader`, returning a `SniffReport` |
| `zip`, `tar` (private) | Header-only archive readers |

**The decision.**

- Every byte-level match is recorded with its evidence. These include the registry's fixed signatures, the framed JSON header, ZIP or tar members that match a registry format's markers, and HDF5 at a doubling offset.
- Two structures, or more than one page of bytes a `.nexus`/`.nxm` header does not account for, make the file a **polyglot**. A polyglot gets trust `guessed` and safety class S2.
- The reported `format` is the match with the highest safety class, so the worst case wins.
- An archive whose directory and headers disagree, or whose member names leave the archive folder, gets **no format**, class S2 and the finding `inconsistent-archive`.
- When no bytes match, a registry format that has no byte signature in this version (`onnx`, `flax-msgpack`, `tensorrt-engine`) is reported from the extension with trust `guessed` and the finding `not-byte-verified`. Otherwise the file is `unknown`.
- `extension_mismatch` is set when the extension claims formats that none of the matches are.

**Refinements in code.** Two registry rules need more than a fixed magic.

- NumPy plain and object arrays share a magic, and the header's `descr` decides between them.
- Raw pickle's one-byte `0x80` must be followed by a protocol byte from 2 to 5.

Folder layouts (Transformers, Diffusers, PEFT and others) are not sniffed here. Grouping them is `UNX-FMT-05`.

**Report fields** (`SniffReport`, JSON with kebab-case enum values):

| Field | Type | Meaning |
|---|---|---|
| `format` | string or null | Registry id |
| `trust` | `derived`, `guessed` or null | `derived` when the bytes prove the format |
| `safety_class` | `S0`, `S1`, `S2` or null | Effective class |
| `default_action`, `guidance` | string or null | From the registry |
| `matches` | array of `{id, safety_class, evidence}` | Every byte-level match |
| `extension`, `extension_claims` | string, array | The hint and what it claims |
| `extension_mismatch`, `polyglot` | bool | The two flags of `UNX-DET-02` |
| `findings` | array of `{code, detail}` | `extension-mismatch`, `polyglot`, `trailing-bytes`, `inconsistent-archive`, `zip-archive`, `tar-archive`, `not-byte-verified`, `unknown` |

## 3. How it is secure

Threat model (STRIDE, short form). The assets are the files outside the approved folder, the process's memory and time, and the user's trust in a label. The attacker controls the folder's contents: names, links, FIFOs, deep or huge trees, and every byte of every file.

| Threat | Control | Reference |
|---|---|---|
| Information disclosure through a link or `..` to a file outside the folder | The path is resolved and checked, then the file is opened, then the open handle is checked again. On Linux this uses the kernel's path for the handle (`/proc/self/fd`). On other Unix systems the device and inode must match, and on Windows size and modification time must match. Links are followed only while the target stays inside the root, which is the Hub-cache rule on page 04 | CWE-22, CWE-59, CWE-367, `UNX-SR-04` |
| Denial of service: FIFO that blocks, deep trees, link loops, millions of files, slow scans | FIFOs, sockets and devices are never opened. The walk is iterative, with loop protection by canonical folder, and has caps on depth, files, entries per folder and wall-clock time | CWE-400, CWE-674, CWE-835 |
| Memory exhaustion through a huge declared header | Lengths are checked against `max_metadata_bytes` (64 MiB) before any allocation, and arithmetic is checked | CWE-400, CWE-190, `UNX-SR-03` |
| Spoofing: a pickle renamed to `.safetensors`, a file valid as two formats | The bytes decide. All signatures are tested, the ZIP end record is searched from the end, HDF5 doubling offsets are tested, and unaccounted bytes are measured. A mismatch or polyglot is flagged and the class is raised to S2 | CWE-436, CWE-434, `UNX-SR-02` |
| Scanner confusion through ZIP tricks | Central directory against local headers, multiple end records, data before the first header, encrypted or multi-disk flags, traversal names. Headers only, nothing decompressed or extracted | CWE-409, CWE-22, OSV CVE-2025-1944 and CVE-2025-1945 (cited on page 04) |
| Code execution from model files | Headers only. No unpickling, importing, rendering or running | `UNX-SR-01` |
| Local paths leaking into reports or logs | Reports carry paths relative to the root only, and errors carry no bytes or absolute paths. The end-to-end test checks this | CWE-200, `UNX-SR-11` |
| Tampered registry | The registry is validated before use, and unknown methods are refused | CWE-20, NIST SP 800-53 SI-10 |

Known gap: ZIP64 directories are reported as `zip64 directory not read by this version` and the file is treated as an inconsistent archive (S2). This fails closed. The `dduf-archive` format needs ZIP64, so it is not recognised until a later task adds the reader.

## 4. How to use it

Add the dependency (workspace path):

```toml
nexus-detect = { path = "crates/nexus-detect" }
```

Scan a folder and sniff every file:

```rust
use nexus_detect::acquire::{scan_root, ApprovedRoot, Limits};
use nexus_detect::registry::FormatRegistry;
use nexus_detect::sniff::sniff_file;

let root = ApprovedRoot::new("/home/me/models")?;
let limits = Limits::default();
let scan = scan_root(&root, &limits)?;
for entry in &scan.files {
    let mut f = root.open(&entry.relative, &limits)?;
    let report = sniff_file(&mut f, FormatRegistry::builtin(), &limits)?;
    println!("{}: {}", entry.relative.display(), serde_json::to_string(&report)?);
}
for skip in &scan.skipped {
    println!("skipped {}: {:?}", skip.relative.display(), skip.reason);
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

Tighter limits, for example for an interactive preview:

```rust
let limits = Limits { max_files: 2_000, max_depth: 6, scan_timeout: std::time::Duration::from_secs(5), ..Limits::default() };
```

Add a format without code. Add an entry with `"method": "magic-bytes"`, an `offset` and a `magic_hex` to `registry/unx-formats.json`, following [`docs/files/unx-taxonomy-and-format-registries.md`](../files/unx-taxonomy-and-format-registries.md). The built-in registry picks it up at the next build. The test `a_format_is_added_by_data_not_code` shows this.

**`Limits` keys:**

| Key | Type | Default | Meaning |
|---|---|---|---|
| `max_metadata_bytes` | u64 | 64 MiB | Largest header read into memory |
| `max_files` | usize | 100,000 | Scan stops and sets `truncated` |
| `max_depth` | usize | 16 | Folders below this are skipped (`too-deep`) |
| `max_entries_per_dir` | usize | 50,000 | Rest of the folder skipped (`too-many-entries`) |
| `scan_timeout` | Duration | 120 s | Scan stops and sets `timed_out` |
| `per_file_timeout` | Duration | 10 s | Sniff returns `DetectError::Limit` |
| `max_archive_entries` | usize | 65,536 | Larger archives are inconsistent |

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `serde` | workspace pin (`1.0`) | Report and registry types | Already in the workspace. Not changed by this work, so no new lookup |
| `serde_json` | workspace pin (`1.0`) | Registry parsing | As above |
| `thiserror` | workspace pin (`1.0`) | Error type | As above |

No new crate was added. `Cargo.lock` only gains the `nexus-detect` package entry.

## 6. Limitations and known risks

- **Formats sniffed by name only.** ONNX, Flax msgpack and TensorRT engines have no byte check yet, so they are reported as `guessed`. Bounded protobuf reading comes with the format readers.
- **ZIP64 is not read.** Such files fail closed as inconsistent archives (S2). Keras v3 `.keras` ZIPs and `.dduf` are affected.
- **Windows handle check is weaker.** It compares size and modification time instead of the handle's real path (`SECURITY-WARNING` in `acquire.rs`). A swap that keeps both is not caught. A Windows API crate would close this and needs approval.
- **Polyglot accounting** covers `.nexus` v1 and `.nxm` v2 today. GGUF and safetensors accounting comes with their header readers (`UNX-FMT-03`, `UNX-FMT-04`).
- **Not yet called by the runtime or desktop.** That is `UNX-DET-07` and `UNX-API-01`.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `path is outside the approved root` | The path or a link on it leaves the folder. Approve the folder that holds the target, for example the whole Hub cache rather than one snapshot |
| A file is in `skipped` with `link-escapes-root` | Same cause as the row above |
| `not a regular file` | FIFO, socket, device or folder. Remove it from the models folder |
| `limit reached: per-file sniff time limit` | Very slow storage. Raise `per_file_timeout` |
| `format: null` with `inconsistent-archive` | The archive's directory and headers disagree, names escape, or it is ZIP64. It is not opened by design |
| `extension-mismatch` | The file was renamed. Rename it to its real format, or delete it if you did not expect that format |

## 8. Test evidence

- Unit tests (18) in `crates/nexus-detect/src/*.rs` cover:
  - Traversal, escaping file and folder links, Hub-cache relative links, link loops, broken links, FIFOs and the caps.
  - Registry validation.
  - ZIP disagreement, traversal, prepended data and truncation; tar traversal and truncation.
  - The sniffer abuse cases: renamed pickle, GGUF plus ZIP, hidden HDF5, trailing bytes after `.nexus`, NumPy object arrays, a huge declared header, unknown and extension-only files, and a format added by data.
- Integration test `crates/nexus-detect/tests/scan_and_sniff.rs`: scan, open and sniff a fixture folder, with no escaping link listed and no absolute path in any report.
- `cargo test --workspace`, 287 passed, 0 failed, 4 skipped: [`2026-11-25_000516Z_nexus-detect_8df262f`](../../HistoryTest/runs/2026-11-25_000516Z_nexus-detect_8df262f/RUN.md).
