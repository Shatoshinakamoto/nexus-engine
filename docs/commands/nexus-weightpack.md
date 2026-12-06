# `nexus-weightpack` — exact (lossless) model-weight packer, opt-in

**Purpose.** Packs a model file (safetensors, GGUF, or any bytes) into an `.nxwp` container that is smaller on
disk and restores **bit for bit**. Restores check a SHA-256 for every 1 MiB tile and for the whole file. It is a
storage and transfer tool; the runtime does not load `.nxwp` files (see [weightpack](../features/weightpack.md)
for when it pays off). Built from the Arena `arena-nexus-engine` compression research (AR-C2).

**Synopsis.**

```
nexus-weightpack pack   <src> <dst.nxwp> [--base FILE] [--tile BYTES] [--threads N] [--min-gain PCT] [--no-self-check]
nexus-weightpack unpack <src.nxwp> <dst> [--base FILE] [--max-output BYTES] [--threads N]
nexus-weightpack verify <src.nxwp> [--base FILE] [--expect-sha256 HEX] [--max-output BYTES] [--threads N]
nexus-weightpack range  <src.nxwp> <offset> <length> <dst> [--base FILE] [--max-output BYTES]
nexus-weightpack bench  <src> [--threads N] [--tile BYTES] [--repeat N] [--min-gain PCT]
```

Build: `cargo build --release -p nexus-weightpack` (binary `target/release/nexus-weightpack`).

**Privileges.** An ordinary user. It reads the files you name and writes only the destination you name. No root,
no network, no services.

## Subcommands

| Command | What it does | Output |
|---|---|---|
| `pack` | Detects BF16/F16/F32/Q8_0/Q4_0 tensors from the safetensors or GGUF header (a hint only), splits each 1 MiB tile into fields, codes them with rANS (or stores them raw), writes payloads, index and footer. Every tile is decoded again and compared before it is written (self-check). | JSON: sizes, ratio, tiles, per-codec sizes, seconds, MB/s |
| `unpack` | Restores the original. Each tile's SHA-256 is checked before its bytes are written; the whole-file SHA-256 is checked at the end; the destination appears only if every check passed. | JSON: sizes, tiles, seconds, MB/s |
| `verify` | Same checks as `unpack` without writing anything. With `--expect-sha256` the restored digest must also equal the one you give (for example the SHA-256 the model hub publishes). | JSON incl. `restored_sha256` |
| `range` | Restores only bytes `[offset, offset+length)` (at most 256 MiB), decoding and verifying just the tiles that overlap. | JSON: offset, length, SHA-256 of the bytes written |
| `bench` | Reads the file into memory, packs and unpacks it `--repeat` times in memory, compares bytes, reports median encode/decode throughput (no disk in the timing). | JSON: ratio, saved %, encode/decode MB/s, per-codec sizes |

## Options

| Option | Type | Default | Allowed | Used by | Effect and security notes |
|---|---|---|---|---|---|
| `--tile BYTES` | integer | `1048576` | 1..16777216 | `pack`, `bench` | Original bytes per tile (rounded down to whole elements/quant blocks). Smaller tiles = finer random access, more index overhead (57 bytes per tile). Values above 16 MiB are refused (CWE-400). |
| `--threads N` | integer | CPU count | 1..64 | all but `range` | Worker threads. Memory use is about `threads x 8 x tile` per batch. |
| `--min-gain PCT` | integer | `1` | 0..50 | `pack`, `bench` | A stream is rANS-coded only when that saves at least PCT percent, otherwise stored raw (faster decode). `0` is **archival mode**: every saving is kept and BF16 uses the `bf16c` codec (mantissa coded per exponent, about 0.5% smaller, about 25% slower decode). No security effect; output is verified the same way. |
| `--base FILE` | path | none | an existing file | `pack`, `unpack`, `verify`, `range` | `pack`: store the source as a delta (`source XOR FILE`) against this base, about 21% smaller for a fine-tune of it; writes a version-2 container that records the base's length and SHA-256. Restoring commands: the base the delta was packed against; it is hashed first and a different one is refused (no output written). Not allowed for a plain file. No other security effect: tile and file hashes still check the restored bytes. |
| `--no-self-check` | flag | off | — | `pack` | Skips decoding each tile after encoding. Faster, but a codec bug would only be found at restore time. **Leave it off** for anything you will delete the original of. |
| `--max-output BYTES` | integer | `1099511627776` (1 TiB) | any | `unpack`, `verify`, `range` | Refuses a container that declares a larger original before reading any tile (decompression-bomb guard, CWE-400/CWE-409). Lower it when restoring untrusted files. |
| `--expect-sha256 HEX` | 64 hex chars | none | `[0-9a-fA-F]{64}` | `verify` | Fails unless the restored file has this digest. Validated by allow-list (CWE-20). |
| `--repeat N` | integer | `3` | 1..20 | `bench` | Repetitions; medians are reported. |

## Exit codes, output, environment

- `0` success; `1` any failure (I/O, invalid container, integrity mismatch, destination exists); `2` usage error.
- Results are one JSON object on stdout; errors one line on stderr. Reports carry the file **name** only, never the
  absolute path, and no file contents (CWE-200, CWE-209).
- Reads no environment variables.

## Safety behaviour

- Destinations are never overwritten: the tool writes `<dst>.partial` with `create_new` and renames it only after
  all checks pass; on failure the partial file is removed (CWE-73). The existence check before the rename is a
  best-effort guard, not an atomic no-overwrite on every filesystem.
- SHA-256 detects corruption. It is **not** proof of who made the file: keep model signatures or the hub's published
  digest and check them with `verify --expect-sha256`.
- The source must not change while `pack` runs; a source that grows is detected and the pack fails.

## Examples

```bash
# Basic: pack a safetensors model and restore it.
nexus-weightpack pack model.safetensors model.nxwp
nexus-weightpack unpack model.nxwp model.restored.safetensors

# Common: check an archived pack against the hub's published SHA-256 without writing anything.
nexus-weightpack verify model.nxwp --expect-sha256 <64-hex-digest> --max-output 2000000000

# Advanced: read one tensor's bytes (offset/length from the safetensors header) without restoring the file.
nexus-weightpack range model.nxwp 1048584 2097152 tensor.bin

# Measure ratio and throughput on this machine (in memory, 4 threads, 5 repeats).
nexus-weightpack bench model.safetensors --threads 4 --repeat 5
```

Windows (owner PC, keep test data on `A:`): the same commands with `nexus-weightpack.exe` and `A:\...` paths.
