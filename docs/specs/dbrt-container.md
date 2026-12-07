# `.dbrt` container, format 2, kind `dbrt-nexus-v1` (`DBRT-NX-1`)

`.dbrt` is the database-style runtime container designed in arena-nexus-engine (`dbrt/`, frozen format 2). Kind
`dbrt-nexus-v1` carries a complete NEXUS model: the `.nexus` v1 manifest plus every tensor's bytes, each in its
own page-aligned extent with its own SHA-256. The engine maps the whole file and runs it exactly like a `.nexus`
file. Reader and writer: `crates/nexus-ollama/src/dbrt.rs`. The Python reader in arena
(`dbrt/dbrt/store.py`) reads the same files.

## Byte layout

| Bytes | Content |
|---|---|
| 0–7 | magic `44 42 52 54 00 01 00 00` (`DBRT\0\1\0\0`) |
| 8–15 | little-endian u64 header length H, at most 16 MiB |
| 16 … 16+H | UTF-8 JSON `{"format": 2, "tensors": {name: entry}, "meta": {...}}` |
| … | zero padding to a 4096-byte boundary, then each tensor at a 4096-aligned offset, zero padding between |

`entry` = `dtype` (allow-list `<f4 <f8 <i4 <i8 <u8 <u2 <i2 |u1 |i1`), `shape` (at most 8 non-negative integers),
`offset` (multiple of 4096, at or after 16+H), `nbytes` (= product(shape) × itemsize, overflow refused),
`sha256` (64 hex characters). Extents must end inside the file and must not overlap. At most 100,000 tensors,
names at most 512 bytes. Formats 1 and 2 have this framing; other values are refused as unsupported.

## Kind `dbrt-nexus-v1`

| Tensor | dtype / shape | Content |
|---|---|---|
| `nexus/manifest` | `|u1` [n], n ≤ 64 MiB | the `NexusManifest` JSON (same schema as `.nexus` v1, `docs/specs/nexus-format.md`) |
| `t/<name>` | `|u1` [byte_len] | the stored bytes of manifest tensor `<name>` (F32, F16, Q8_0, Q4_0 or grouped ternary, unchanged) |
| `ext/...` | any | reserved for optional sections (for example a passage store); validated, then ignored |

Rules the reader enforces:

* `meta.kind` must be `dbrt-nexus-v1`. Other kinds (`dbrt-cnb-tree-v1`, `dbrt-moe-v1`, ...) are dbrt-runtime
  models and are refused as "not a NEXUS model".
* The manifest's SHA-256 is checked before it is parsed. `format_version` must be 1, and `payload_sha256` must
  be absent: a `.dbrt` file is verified per tensor.
* For every manifest tensor, `t/<name>` must exist with `byte_offset` = its offset and `byte_len` = its `nbytes`
  exactly. A `t/` extent the manifest does not name, or any tensor outside `nexus/manifest`, `t/` and `ext/`, is
  refused.

`meta` also holds `nexus_format_version`, `arch` (`name: "nexus"`, `family`, `kind`, `layers`, `vocab_size`,
`hidden_size`, `experts`) and `source` (`format`, `quant_policy`). These are informative; the manifest is
authoritative.

## Integrity

The manifest digest is checked at open. Weight digests are checked by `DbrtModel::verify_tensors`, which the
engine calls on load unless `NEXUS_VERIFY_WEIGHTS=0` (the same switch as for `.nexus` payload digests), and
which `nexus-ollama dbrt-verify` and `dbrt-unpack` always call. The writer re-opens and verifies its output before
the atomic rename.

## Versioning

The framing is frozen (format 2). A new kind of model is a new `meta.kind`; a change to the framing would be
format 3. Readers ignore unknown `meta` keys.
