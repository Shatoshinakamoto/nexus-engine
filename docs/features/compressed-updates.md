# Compressed `.nxu` transport and round deltas

Roadmap row **NT-13** of [`NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md); design section 17.3
and decision NTD-11 of [`network-training-design.md`](../architecture/network-training-design.md). Code:
`crates/nexus-runtime/src/nxu_wire.rs`. Commands: [`update pack` / `update unpack`](../commands/update.md#update-pack).
Format: [`files/nxz-format.md`](../files/nxz-format.md).

## 1. Overview

Shared updates for 600B-class models are tens of megabytes (design 17.1). This feature makes them smaller on the wire
without losing a single bit, so live network training over home connections is practical. The owner asked for layered
"compress, then compress again" compression; we measured that and kept **one** pass, because the second pass made the
file slightly bigger (see section 6). What does help a lot is sending only the **difference from the previous round**.

**Built now:** the `.nxz` codec, `update pack` / `update unpack`, fuzzing. **Not yet:** the network that carries the
files (NT-08), automatic choice of the previous round and asking for the full file when it is missing.

## 2. How it works

```mermaid
flowchart LR
  N[signed .nxu] --> X{previous round held by the receiver?}
  X -->|yes| D[XOR with previous .nxu]
  X -->|no| S
  D --> S[byte-shuffle, stride 2 for BF16]
  S --> Z[DEFLATE level 9, miniz_oxide]
  Z --> W[.nxz: header + zlib stream]
  W -. network .-> R[receiver: cap declared size, exact-size inflate]
  R --> H[SHA-256 must match the header]
  H --> V[.nxu signature check, then full verifier against the base]
```

1. **Pack:** the sender checks the `.nxu` signature, optionally XORs it with the previous round's `.nxu`, shuffles
   bytes so float exponents sit together, and DEFLATEs once.
2. **Unpack:** the receiver reads the 48-byte (or 80-byte) header first, refuses a declared size above its cap,
   inflates into a buffer of exactly that size, refuses a stream that wants more room, ends early or leaves bytes
   unread, then checks the SHA-256 and the `.nxu` signature before writing anything.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Decompression bomb | Declared size capped before decoding; output buffer exactly that size; a stream wanting more is refused | CWE-409, CWE-400 |
| Size lies, truncation, trailing data | Written length must equal declared length; whole input must be consumed | CWE-20 |
| Corrupted or swapped payload | Adler-32 in the stream, then SHA-256 of the result against the header | CWE-345, NIST SI-7 |
| A forged update hidden in a valid wrapper | The signature lives inside the `.nxu`; `unpack` checks it before writing; `verify` checks the base | CWE-347 |
| Delta against the wrong previous file | The previous file's SHA-256 is in the header and re-hashed on use | CWE-345 |
| Memory-unsafe decoder | Pure-Rust `miniz_oxide` (`#![forbid(unsafe_code)]`), no C library in the parser path | CISA Secure by Design |
| Overwriting files | Outputs created new (hard-link from a `.part` file), never replaced | CWE-59, CWE-367 |
| Leaking internals | Fixed `wire_*` reason codes only | CWE-209 |

## 4. How to use it

```bash
# Round 1: full file (stride 2 for BF16 adapters, 4 for F32)
nexus-runtime update pack round1.nxu --out round1.nxz --stride 2

# Round 2: only the difference from round 1, which the receiver already has
nexus-runtime update pack round2.nxu --out round2.nxz --against round1.nxu

# Receiver
nexus-runtime update unpack round1.nxz --out got1.nxu
nexus-runtime update unpack round2.nxz --out got2.nxu --against got1.nxu
nexus-runtime update verify got2.nxu --base models/base.safetensors --arch llama
```

`pack` prints `nxu_bytes`, `nxz_bytes` and `ratio`. All options: [`commands/update.md`](../commands/update.md#update-pack).

## 5. Dependencies

| Crate | Version | Purpose | CVE check |
|---|---|---|---|
| `miniz_oxide` | =0.9.1 (`default-features = false`, `with-alloc`) | DEFLATE / zlib, pure Rust, `forbid(unsafe_code)` | OSV and RustSec: no advisories (checked 2026-11-30) |
| `adler2` | 2.0.x (via `miniz_oxide`) | Adler-32 checksum | OSV and RustSec: no advisories (checked 2026-11-30) |

Considered and not chosen: `ruzstd` (RUSTSEC-2026-0344 decompression bomb, fixed in 0.9.1, and RUSTSEC-2024-0400) and
`lz4_flex` (RUSTSEC-2026-0041, and a lower ratio on this data). Their history is in the decoder path that matters most
here; DEFLATE with an exact-size buffer was enough.

## 6. Limitations and known risks

Measured on synthetic BF16-like adapter bytes (2026-11-30, run in section 8):

| Method | Size or ratio |
|---|---|
| Plain DEFLATE | 1.29x |
| Byte-shuffle + DEFLATE (kept) | 1.44x |
| Compressing the result again | 278,321 to 278,420 bytes: slightly bigger, so one pass only |
| Round delta, few values changed | 592 bytes against 278,181 for the full file |
| Real signed `.nxu` in the CLI test (BF16, 1,848 bytes) | 894 bytes full, 295 bytes as a round delta |

- Adapter values are close to random noise, so no lossless method gets more than about 1.5x on a fresh update; the big
  saving is the round delta, and it depends on how much a peer's adapter changes between rounds.
- F32 adapters compress only about 1.18x (design NTD-11): BF16 adapters are the better wire format.
- Real sizes so far (runtime thread, 2026-11-30): Qwen 2.5 7B rank 8 all projections about 40 MB BF16; DeepSeek-Coder-V2-Lite rank 8 13.8 MB BF16 ([run](../../HistoryTest/runs/2026-11-30_224241Z_runtime-deepseek-train_dac2058/RUN.md)); DeepSeek 671B estimated at about 126 MB BF16, about 88 MB after one pass. Compression of those real files is not measured yet.
- No network yet: NT-08 will carry `.nxz` files and handle "I don't have that previous round, send the full file".

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `wire_missing_previous` | Pass the right earlier round with `--against`, or ask the sender for the full file. |
| `wire_too_large` | The file claims to be larger than `--max-mib`; raise it only if you expect updates that big. |
| `wire_size_mismatch`, `wire_corrupt`, `wire_hash_mismatch` | The file is damaged or crafted: discard it. |
| `there is nothing to pack` | The input file is empty. |
| A `.nxu` refusal code after decoding | The wrapper was fine but the update inside is not; see [`files/nxu-format.md`](../files/nxu-format.md). |

## 8. Test evidence

- [`2026-11-30_094527Z_nxz-transport_f65845d`](../../HistoryTest/runs/2026-11-30_094527Z_nxz-transport_f65845d/RUN.md):
  19 `nxu` + `nxu_wire` unit tests (ratios, second pass, round delta, bomb, size lie, trailing bytes, truncation,
  bit flip, hash, header checks), `nxz_cli` end to end, `aggregate_cli`, `nxu_cli`. All passed.
- [`2026-11-30_094913Z_nxz-fuzz_f65845d`](../../HistoryTest/runs/2026-11-30_094913Z_nxz-fuzz_f65845d/RUN.md): the fuzzer
  found that an empty input broke the round-trip property (no memory-safety issue); fixed by refusing empty input on
  both sides.
- [`2026-11-30_100649Z_nxz-fuzz_a870469`](../../HistoryTest/runs/2026-11-30_100649Z_nxz-fuzz_a870469/RUN.md) (crash input replayed, then 141,923 runs in 120 s, no crash), [`2026-11-30_101540Z_runtime_a870469`](../../HistoryTest/runs/2026-11-30_101540Z_runtime_a870469/RUN.md) (full lib + bins, 721 passed, 0 failed).
