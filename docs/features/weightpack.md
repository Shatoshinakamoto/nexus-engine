# NXWP exact weight packing (`nexus-weightpack`, opt-in)

Attribution: field-split ("NXME") and conditional-mantissa ("NXMC") ideas from the arena-nexus-engine research
(Arena, arena.ai) chapters 36-41; rANS after Fabian Giesen's public-domain ryg_rans (CC0 1.0); GGUF block layouts
from ggml (MIT). See [CREDITS.md](../../CREDITS.md). Audit ids `AR-C1`..`AR-C5` in
[arena-suggestions-audit](../research/arena-suggestions-audit.md).

## 1. Overview

`nexus-weightpack` packs a model file (safetensors, GGUF, or any bytes) into a `.nxwp` container and restores it
**bit for bit**. It is lossless: weights are not quantized or changed. Use it to store or move model files in
less space. The runtime does **not** load `.nxwp` yet; restore first (`unpack`). Delete the crate folder
`crates/nexus-weightpack` and its workspace line to remove it.

## 2. How it works

```mermaid
flowchart LR
  A[model file] --> B[layout detect: safetensors JSON / GGUF tensor table]
  B --> C[tiles of ~1 MiB, whole elements or quant blocks]
  C --> D{same length + SHA-256 as an earlier tile?}
  D -- yes --> R[ref: 4-byte tile number]
  D -- no --> E[field split per dtype]
  E --> F[4-lane rANS per stream, or raw if gain < min-gain]
  F --> G{repeated 32-byte blocks >= 3%?}
  G -- yes --> H[also try DEFLATE, keep smaller]
  G -- no --> I[payload]
  H --> I
  I --> J[index: offsets, codec, SHA-256 per tile; footer: whole-file SHA-256]
```

- **Field split.** BF16: exponent byte and (sign, 7 mantissa bits). F16: high/low bytes. F32: exponent,
  (sign, top mantissa), two low bytes. Q8_0/Q4_0: scale halves and codes. K-quants and Q4_1/Q5_0/Q5_1: each block
  field is its own stream, 4-bit and 2-bit fields unpacked to symbols. Each stream is rANS coded (12-bit
  probabilities, 4 interleaved lanes).
- **Archival mode** (`--min-gain 0`): BF16 uses `bf16c`, which codes (sign, top 3 mantissa bits) separately for each
  frequent exponent value. This is Arena NXMC's "mantissa given exponent" idea, the only Arena prediction idea
  that won on real trained weights.
- **Duplicates** (`ref`): a tile identical to an earlier one (same length and SHA-256), such as tied input and
  output embeddings stored twice, is stored as a 4-byte reference.
- **Repeated blocks**: order-0 coding cannot see repeated rows (for example untrained embedding rows). Tiles whose
  sampled 32-byte chunks repeat at least 3% of the time also try DEFLATE.
- **Random access**: `Reader::read_range` decodes only the tiles that overlap a byte range.
- **Delta against a base (`--base`, AR-C6)**: a fine-tune shares most high bits with its base model. Packing with
  `--base BASE` stores `tuned XOR base` per tile (same offsets; bytes past the base's end are kept as they are).
  Tile and whole-file SHA-256 still cover the tuned file's own bytes. Measured on SmolLM2-135M instruct vs base
  (BF16): 178.6 MB alone, 141.2 MB as a delta (-21%), restore byte-exact. Origin: arena lab L11a (entropy
  estimate 8.38 vs 10.67 bits per weight).

Container: `NXWP` magic, version 1 (version 2 = delta file: header adds base length u64 + base SHA-256), tile size; payloads; index of 57-byte entries (original offset u64, length u32,
payload offset u64, payload length u32, codec u8, SHA-256); 56-byte footer (index offset, tile count, original
length, original SHA-256, magic). Codec ids: 0 bytes, 1 deflate, 2 bf16, 3 f16, 4 f32, 5 q8_0, 6 q4_0, 7 q4_k,
8 q5_k, 9 q6_k, 10 q4_1, 11 q5_0, 12 q5_1, 13 bf16c, 14 ref.

## 3. How it is secure

Threat model: a `.nxwp` file may come from an untrusted peer or a damaged disk. Attacker goals: crash or hang the
reader, exhaust memory or disk, or make it return wrong bytes that look valid.

| Control | Threat | Reference |
|---|---|---|
| Per-tile SHA-256 checked after every decode; whole-file SHA-256 checked at the end of `unpack`/`verify` | silent corruption, tampering | NIST SI-7, SC-13 |
| `--max-output` checked against the declared length before any tile is read; tile size at most 16 MiB; tile count capped; DEFLATE output bounded by the tile length | decompression bomb, memory exhaustion | CWE-400, CWE-409 |
| Index must be contiguous in both spaces, non-empty, overflow-checked, and cover the file exactly | out-of-bounds reads, overlapping tiles | CWE-20, CWE-787, CWE-190 |
| rANS decoder validates the frequency table sum, every slot, final states and word count | malformed streams | CWE-20, CWE-125 |
| A `ref` must point to a strictly earlier, non-reference tile of equal length; the decoded target is checked against the reference's own SHA-256 | reference loops, chains, size confusion, forged references | CWE-835, CWE-130 |
| `pack` self-check decodes every tile right after encoding (fail closed); the source length is re-checked at the end | codec bugs, a file that changes while read | CWE-367 |
| Output written to `<dst>.partial` and renamed only after success; an existing destination is refused | partial or clobbered outputs | CWE-73 |
| Reports carry file names only and fixed error strings | information leaks | CWE-200, CWE-209 |
| Safe Rust only, no `unsafe` | memory safety | CISA Secure by Design |

SHA-256 here is for integrity, not authenticity: anyone can write a valid `.nxwp`. Check the restored file's
digest against a trusted source (`verify --expect-sha256`) or a signed manifest.

## 4. How to use it

```bash
cargo build -p nexus-weightpack --release
B=target/release/nexus-weightpack
$B pack model.safetensors model.nxwp --threads 4            # fast mode
$B pack model.safetensors model.nxwp --min-gain 0           # archival mode, smallest
$B verify model.nxwp --expect-sha256 <64 hex>               # decode and check, no output file
$B unpack model.nxwp model.safetensors --max-output 2000000000
$B range model.nxwp 4096 1024 part.bin                      # bytes [4096, 5120) only
$B bench model.safetensors --repeat 3                       # ratio and MB/s in memory
$B pack tuned.safetensors tuned.nxwp --base base.safetensors   # fine-tune as a delta (about 21% smaller)
$B unpack tuned.nxwp tuned.safetensors --base base.safetensors # needs the exact same base
```

Full flags: [nexus-weightpack command page](../commands/nexus-weightpack.md).

## 5. Dependencies

| Crate | Version (workspace pin) | Purpose | CVE check |
|---|---|---|---|
| `sha2` | 0.10.9 (Cargo.lock) | tile and file SHA-256 | OSV.dev query 2026-12-06: no advisories |
| `miniz_oxide` | 0.9.1 (Cargo.lock) | DEFLATE for headers and repeated-block tiles | OSV.dev query 2026-12-06: no advisories |
| `zstandard` (Python, 0.25.0) | bench venv only | zstd controls in `scripts/real/weightpack_baselines.py`, not shipped | OSV.dev query 2026-12-06: no advisories |

## 6. Limitations and known risks

- Lossless coding of trained weights has a hard floor: BF16 exponent entropy is about 2.6 bits and sign+mantissa
  about 7.97 bits, so about 66% of the original is the order-0 limit. Context models measured gain at most 0.05 bit.
- Quantized files gain little (Q8_0 about 7%, Q4_K_M about 6%): their codes are already near-random.
- The F32 field split is weaker than zstd+shuffle on stories15M once duplicates are removed (0.83 per F32 tile).
  stories15M Q4_0 is still behind xz-6 (0.476 vs 0.441).
- A delta file is useless without its exact base: keep the base (its SHA-256 is in the header, and a different
  base is refused before any byte is written). Restoring also reads the base, so it is slower (about 170 MB/s
  measured end to end, 4 threads, against about 300 MB/s for a plain file).
- Dedup works within one file and on tile-aligned duplicates only. Cross-file dedup is not built.
- **Cost gate** (Arena ch.37, `C/B + U/D < U/B`): reading packed and decoding beats reading the raw file only when
  disk/network speed `B < D x (1 - ratio)`. With D about 390 MB/s and ratio 0.663 (Qwen BF16, 4 threads) that is
  B below about 130 MB/s: hard disks, network shares, internet downloads. On NVMe (2-7 GB/s) loading `.nxwp`
  directly would be slower, which is why the runtime does not do it (`AR-C4` open). Measured 2026-12-06 on the
  cloud host: disk 1.8-2.1 GB/s uncached vs break-even ~155 MB/s (D 460 MB/s), gate fails. Check a host with
  `scripts/real/ar_c4_cost_gate.sh FILE` (run `HistoryTest/runs/2026-12-06_210526Z_ar-c4-cost-gate_de4fe59`).

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `declared output larger than --max-output` | the container claims a bigger original | raise `--max-output` only if you trust the file |
| `tile SHA-256 mismatch` / `whole-file SHA-256 mismatch` | damaged or altered file | fetch it again; never use the partial output |
| `bad reference target` | forged or damaged `ref` tile | as above |
| `delta file: attach the base first (--base)` | a delta file restored without its base | add `--base` with the base it was packed against |
| `base file does not match ...` | a different base file | use the exact base; check its SHA-256 |
| `not a delta file; no base needed` | `--base` given for a plain file | drop `--base` |
| `destination exists` | refusing to overwrite | choose another path or remove the old file yourself |
| low MB/s | machine busy or compiling | benchmark on an idle machine; use `--threads` |

## 8. Test evidence

- Delta mode (AR-C6): [real-codec check before building](../../HistoryTest/runs/2026-12-06_104110Z_weightpack-delta_8a7818b/RUN.md) (0.664 -> 0.525) and [CLI run](../../HistoryTest/runs/2026-12-06_104400Z_weightpack-delta_7cfd133/RUN.md): plain 178,612,268 bytes, delta 141,220,870, restored SHA-256 equal, missing and wrong base refused. Unit test `delta_against_base_roundtrips_is_smaller_and_needs_the_right_base`.

Results on real files (cloud, 4 vCPU), fast mode, ratio = packed / original (lower is better), against the
strongest control for that file:

| File | NXWP | Best control | Decode MB/s (4 threads) |
|---|---|---|---|
| Qwen2.5-0.5B BF16 safetensors (988 MB) | 0.6633 (archival 0.6597) | zstd-19 + 2-byte shuffle 0.6762 | 387 |
| SmolLM2-135M BF16 safetensors | 0.6638 (archival 0.6604) | zstd-19 + shuffle 0.6762 | 397 |
| SmolLM2-135M F16 GGUF | 0.6595 | zstd-19 + shuffle 0.6704 | 348 |
| SmolLM2-135M Q8_0 GGUF | 0.9256 | zstd-19 0.9472 | 342 |
| SmolLM2-135M Q4_K_M GGUF | 0.9426 | zstd-19 0.9667 | 304 |
| stories15M F32 GGUF | 0.5153 | zstd-19 + 4-byte shuffle 0.6693 | 392 |
| stories15M Q8_0 GGUF | 0.3857 | xz-6 0.4998 | 494 |
| stories15M Q4_0 GGUF | 0.4759 | xz-6 0.4411 (NXWP loses) | 463 |

Arena head-to-head on the same 10.55 MB Qwen layer-10 slice: Arena NXME 7,038,236 bytes, decode 0.74 MB/s;
Arena NXMC adaptive 7,009,143 bytes, 791 s encode; NXWP `bf16c` 7,007,730 bytes.

Every file passed a disk round trip (pack, verify with the source SHA-256, unpack, `cmp` identical).

- [2026-12-06_062345Z_weightpack-bench_a55595d](../../HistoryTest/runs/2026-12-06_062345Z_weightpack-bench_a55595d/RUN.md): final benchmark, 8 files, both modes, 1 and 4 threads, disk round trips.
- [2026-12-06_061639Z_weightpack-bench_9d847ad](../../HistoryTest/runs/2026-12-06_061639Z_weightpack-bench_9d847ad/RUN.md): same before the repetition probe (stories15M Q8_0 0.5548, Q4_0 0.8477).
- [2026-12-06_062909Z_weightpack-baselines_a55595d](../../HistoryTest/runs/2026-12-06_062909Z_weightpack-baselines_a55595d/RUN.md): zlib/xz/zstd controls and Arena codec runs.
- [2026-12-06_062946Z_weightpack_a55595d](../../HistoryTest/runs/2026-12-06_062946Z_weightpack_a55595d/RUN.md): clippy and 12 unit tests.
- [2026-12-06_055632Z_weightpack_5e1e03d](../../HistoryTest/runs/2026-12-06_055632Z_weightpack_5e1e03d/RUN.md): first unit-test run.
