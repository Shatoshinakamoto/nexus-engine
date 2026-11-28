# Native Ollama / GGUF / SafeTensors Ingestion and Compiler (F-21)

## Overview

`crates/nexus-ollama` is the native Track 2 ingestion and compilation layer. Its code covers Ollama manifests/content-addressed blobs, GGUF v2/v3 tensors and supported quant encodings, SafeTensors (including sharded inputs), architecture metadata, synthetic fixtures, and writing the versioned `.nexus` container described in [`../specs/nexus-format.md`](../specs/nexus-format.md).

The compiler is intended to inspect and validate source data before conversion, preserve model identity/metadata, report conversion fidelity, and reject malformed or unsafe paths. The implementation and integration tests are present in the repository; do not infer broad checkpoint compatibility, production security, or quality preservation without running the Rust tests and comparing real model outputs. In particular, dense-to-MoE or dense-to-SSM transformations are not general file rewrites: they require model-specific training or distillation.

**Verification caveat:** the toolchain was unavailable during the branch's local validation. Run `cargo test -p nexus-ollama` and the full workspace suite before release claims. F-21 is M6 work in progress, not a claim that every Ollama tag or Hugging Face repository is supported.


## How it works

The native compiler resolves the local model, reads container metadata and
tensors, maps supported architecture roles and writes either a `.nexus` v1
container or a 4096-byte page-aligned 8-segment `.nxm` v2 container
(`--format auto|nexus-v1|nxm-v2`, `compile_auto_format`, `wrap_nexus_v1_into_nxm_v2_streaming`)
with a conversion report and domain-separated SHA-256 segment Merkle root
(`NXM_COMPILED_MERKLE_SCHEME`). Native container inspection and loading route
through a single magic-byte entry point (`UniversalContainer::open` in
`crates/nexus-ollama/src/universal.rs`, `UNX-FMT-02`), identifying `.nexus` v1,
`.nxm` v2, and page-aligned `SafeTensors-NX` from header bytes rather than file
extensions and mapping embedded `SEG 2` payloads from the same open file handle
(`NexusFile::open_range_from_handle`). GGUF pre-tokenizer and SentencePiece
space-prefix metadata, and the supported `qwen3-coder` Ollama config renderer,
are preserved in optional tokenizer fields. The renderer is not inferred from
the model name; other renderers are not implemented by this path. Existing files
need reconversion to acquire the new fields. Tensor fidelity metrics are not an
inference parity test.

## How it is secure

Model paths and binary sizes are validated at the ingestion boundary to reduce
CWE-22 and CWE-400 risks, consistent with OWASP ASVS input-validation principles.
`UniversalContainer::open` enforces magic-over-extension dispatch (`UNX-SR-02`,
CWE-436), refuses pickle (`0x80`), ZIP (`PK\x03\x04`), GGUF, and unknown magics
fail-closed in the native container loader (`UNX-SR-01`, `UNX-INV-10`), caps
`.nxm` v2 `SEG 0`/`SEG 1` metadata reads at 16 MiB (`CWE-400`), verifies the
segment Merkle root before mapping `SEG 2` (`UNX-SR-06`, FIPS 180-4), and maps
weights from the same open file handle (`UNX-SR-19`, CWE-367). Treat checkpoints
as untrusted input and apply resource limits.

## How to use it

Use `nexus-ollama inspect <model>` to inspect a cached model, `.nexus` v1, or
`.nxm` v2 container, and `nexus-ollama compile <source> --output <path.nxm> --format nxm-v2`
(or `--help`) for supported conversion arguments. The Windows
validation guide explains the default live-model plan, its large-model resource
requirements, and how to select additional exact cached tags or run Llama only.

## Dependencies

The native compiler requires the Rust workspace toolchain; Ollama model lookup
requires a readable local model store. No live validation model is downloaded.

## Limitations

Conversion success and preserved tensor bytes do not prove correct tokenizer,
chat-template, or runtime inference behavior. Not all model families or tensor
encodings are supported.

## Troubleshooting

Check the inspection report and model-store path when lookup fails. For incorrect
output, retain the conversion report and compare actual inference with the
original model, not just tensor similarity.

## Test evidence

- The Ollama crate's unit tests (47 `#[test]` cases in `crates/nexus-ollama/src/`) and its 8 integration test files pin the store ingestion and readers: `~/.ollama/models` discovery (`manifests/` + `blobs/sha256-*` with the `CWE-22` allow-list and SHA-256 verification), GGUF v2/v3 reading with 21 GGML block dequantizers, `.safetensors`/`config.json`/sharded-index parsing, the architecture classifier (Dense Transformer, Sparse MoE, Mamba/SSM & Hybrid) and the unified `.nexus` v1 container (F-21/F-22, `M6`).
- Run with `cargo test -p nexus-ollama` and the full workspace suite; the toolchain was unavailable during the branch's local validation, so the release gate is the workspace run (F-21 is M6 work in progress, not a claim that every Ollama tag or Hugging Face repository is supported).
