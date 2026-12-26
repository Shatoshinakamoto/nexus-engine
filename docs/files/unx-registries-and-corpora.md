# `registry/unx-*.json` — pinned Hugging Face tasks, public digest corpus, and golden container expectations (`UNX-P0`)

**What these files are, where they live, and what reads them.**

| File | Location | Read by | Purpose (`UNX-P0`) |
|---|---|---|---|
| `unx-hf-tasks.json` | `registry/unx-hf-tasks.json` | `tests/test_unx_p0_registries.py`, `crates/nexus-detect` (compiled in; the Tag Record writer allow-lists task ids and takes `pinned_version` from it since 2026-11-25), and planned `UNX-P1` taxonomy loaders | Pinned machine-readable copy of `@huggingface/tasks` (`0.22.27`, verified byte-identical `src/pipelines.ts` to `0.21.28` and `0.22.26`), carrying the 57 Hub `pipeline_tag` ids, 7 Hub groups, 75 subtask entries, `hide_in_models` flags, and the 6 `nx:` extensions (`UNX-TAX-01`, `UNX-TAX-02`). |
| `unx-test-corpus.json` | `registry/unx-test-corpus.json` | `tests/test_unx_p0_registries.py`, and planned `UNX-P1`+ tagger accuracy harness (`UNX-QA-02`) | Digest-only public model test corpus (12 repositories on Hugging Face Hub with commit revisions, LFS SHA-256 digests, SPDX licences, safety classes, and expected tags; zero model weights in git) (`UNX-QA-01`). |
| `unx-golden-containers.json` | `registry/unx-golden-containers.json` | `crates/nexus-ollama/tests/golden_container_corpus.rs` and `tests/test_unx_p0_registries.py` | Byte-level expectations (file sizes, header flags, offsets, and FIPS 180-4 SHA-256 digests) for deterministic `.nexus` v1, `.nxm` v2, and `SafeTensors-NX` containers, guarding `UNX-INV-01`, `UNX-INV-02`, and `UNX-INV-08` (`UNX-CON-15`). |

---

## 1. Format and syntax

All three files are strict UTF-8 JSON with LF line endings and `"schema_version": 1`.

### 1.1 `registry/unx-hf-tasks.json`
- `package`: `"@huggingface/tasks"`
- `pinned_version`: `"0.22.27"` (compared against `baseline_compared_version`: `"0.21.28"`).
- `source_sha256`: 64-character lowercase hex SHA-256 of upstream `src/pipelines.ts` (`52a8a7f0be4bd931797e026e0c25014b5a9051737ca62467c7e2cc546e145218`).
- `modalities`: the 7 Hub task groups (`multimodal`, `nlp`, `cv`, `audio`, `tabular`, `rl`, `other`).
- `tasks`: 57 objects `{id, name, modality, hide_in_models, hide_in_datasets, color, subtasks: [{type, name}]}`.
- `nx_extensions`: 6 NEXUS-namespaced extensions (`nx:voice-chat`, `nx:image-outpainting`, `nx:speaker-diarization`, `nx:frame-interpolation`, `nx:ocr`, `nx:unknown`), each mapping `nearest_hub_ids` back to valid `tasks[].id` entries.

### 1.2 `registry/unx-test-corpus.json`
- `weights_committed_in_git`: `false` (enforced by test).
- `entries`: array of `{corpus_id, repo_id, revision_sha, spdx_license, license_flags, format_family, safety_class, support_tier_target, expected_tags, files: [{rfilename, size, sha256}]}`.

### 1.3 `registry/unx-golden-containers.json`
- `nexus_v1`: 4 entries (`DenseTransformer`, `SparseMoe`, `MambaSsm`, `HybridAttentionSsm`) recording `total_bytes`, `flags`, `alignment`, `manifest_offset`, `manifest_len`, `payload_offset`, `payload_len`, `manifest_sha256`, and `file_sha256`.
- `nxm_v2`: 8-segment container entry recording `total_bytes`, `encrypted_segments_mask`, `global_merkle_root_hex`, all 8 `(index, offset, length, sha256)` segment descriptors, and `file_sha256`.
- `safetensors_nx`: 4096-byte page-aligned polyglot entry recording `total_bytes`, `header_json_len`, and `file_sha256`.

---

## 2. Entry inventory (added 2026-11-24)

### 2.1 `registry/unx-hf-tasks.json`
- **57 Hub task ids & 75 subtasks** — added 2026-11-24 for `UNX-TAX-01` / `UNX-TAX-02` (`docs/roadmap/universal-nxm/03-capability-and-tag-taxonomy.md` §4.1–4.2) so NEXUS carries Hugging Face `pipeline_tag` identifiers verbatim without hard-coded ad-hoc translations.
- **6 `nx:` extensions** — added 2026-11-24 from `03-capability-and-tag-taxonomy.md` §4.3 (`nx:voice-chat`, `nx:image-outpainting`, `nx:speaker-diarization`, `nx:frame-interpolation`, `nx:ocr`, `nx:unknown`) for capabilities without a 1:1 Hub `pipeline_tag`.

### 2.2 `registry/unx-test-corpus.json` (all added 2026-11-24 for `UNX-QA-01`, read live from `huggingface.co/api/models`)
1. `unx-corpus-01-tinyllama-safetensors` (`TinyLlama/TinyLlama-1.1B-Chat-v1.0`, `Apache-2.0`) — baseline `S0` Transformers safetensors text decoder.
2. `unx-corpus-02-qwen25-gguf` (`Qwen/Qwen2.5-0.5B-Instruct-GGUF`, `Apache-2.0`) — `S0` GGUF v3 chat and tool-calling model.
3. `unx-corpus-03-minilm-sentence-transformers` (`sentence-transformers/all-MiniLM-L6-v2`, `Apache-2.0`) — `S0` Sentence-Transformers layout (`modules.json` + pooling config).
4. `unx-corpus-04-bge-reranker` (`BAAI/bge-reranker-base`, `MIT`) — cross-encoder reranker whose Hub `pipeline_tag` is `text-classification` while structural head derives `text-ranking` (`03-capability-and-tag-taxonomy.md` §5).
5. `unx-corpus-05-whisper-tiny-asr` (`openai/whisper-tiny`, `Apache-2.0`) — `S0` encoder-decoder `automatic-speech-recognition` checkpoint.
6. `unx-corpus-06-clip-vit-b32` (`openai/clip-vit-base-patch32`, `MIT`) — `S0` dual vision/text encoder (`zero-shot-image-classification`).
7. `unx-corpus-07-segmind-tiny-sd-diffusers` (`segmind/tiny-sd`, `CreativeML-OpenRAIL-M`) — multi-folder `S0` Diffusers pipeline (`model_index.json`, RAIL restriction flags).
8. `unx-corpus-08-sdxl-lightning-lora-and-unet` (`ByteDance/SDXL-Lightning`, `OpenRAIL++`) — single-file safetensors UNet, LoRA, and checkpoint bundles.
9. `unx-corpus-09-peft-lora-adapter` (`peft-internal-testing/tiny-random-BertModel-lora`, `Apache-2.0`) — `S0` PEFT LoRA adapter (`adapter_config.json` + `adapter_model.safetensors`).
10. `unx-corpus-10-xenova-minilm-onnx` (`Xenova/all-MiniLM-L6-v2`, `Apache-2.0`) — `S1` Transformers.js ONNX graph repository.
11. `unx-corpus-11-piper-voices-onnx` (`rhasspy/piper-voices`, `MIT`) — `S1` Piper `.onnx` + `.onnx.json` `text-to-speech` voice repository.
12. `unx-corpus-12-bert-legacy-pickle-refusal` (`google-bert/bert-base-uncased`, `Apache-2.0`) — dual-format repository carrying both `pytorch_model.bin` (`S2` / `T4` pickle refusal test) and `model.safetensors` (`S0` safe sibling).

### 2.3 `registry/unx-golden-containers.json` (all added 2026-11-24 for `UNX-CON-15`)
- `golden-nexus-v1-dense-transformer`, `golden-nexus-v1-sparse-moe`, `golden-nexus-v1-mamba-ssm`, `golden-nexus-v1-hybrid-attn-ssm` — lock `.nexus` v1 wire format (`UNX-INV-01`).
- `golden-nxm-v2-8-segment` — locks `.nxm` v2 4096-byte page-aligned 8-segment wire format (`UNX-INV-02`).
- `golden-safetensors-nx-polyglot-v1` — locks 4096-byte page-aligned `SafeTensors-NX` polyglot compatibility (`UNX-INV-08`).

---

## 3. How to safely add, change, or remove entries

1. **`unx-hf-tasks.json`**: Re-fetch `src/pipelines.ts` from `@huggingface/tasks` at each `UNX` phase boundary (`UNX-G2`), record the new version and `source_sha256`, and never delete an existing task id without the deprecation procedure of `UNX-TAX-07`. Owner approval is required for new `nx:` extensions.
2. **`unx-test-corpus.json`**: Query `https://huggingface.co/api/models/<org>/<name>?blobs=true` on explicit operator request (`UNX-D7`, `UNX-SR-12`), verify the SPDX licence and restriction flags, record `revision_sha` and LFS `sha256` digests only, and never commit binary weights or local filesystem paths (`UNX-SR-11`).
3. **`unx-golden-containers.json`**: Existing golden entries **must not** change unless the owner explicitly approves a breaking wire-format change (`UNX-INV-01`, `UNX-INV-02`). Only when adding a new additive fixture, run `NEXUS_WRITE_GOLDEN_CORPUS=1 cargo test -p nexus-ollama --test golden_container_corpus`, inspect `git diff registry/unx-golden-containers.json` to confirm existing hashes did not shift, and get owner sign-off in PR review.

---

## 4. Security risks of misconfiguration

- **Silent container compatibility break (`CWE-436`, `UNX-INV-01`/`02`).** Blindly regenerating `unx-golden-containers.json` with `NEXUS_WRITE_GOLDEN_CORPUS=1` after an accidental struct-field or alignment change masks wire-format regressions that break existing user `.nexus` and `.nxm` files.
- **Unvalidated paths or weights in the corpus (`CWE-22`, `CWE-502`, `UNX-SR-01`/`04`).** Adding relative `..` components in `rfilename` or committing raw `.pt`/`.pkl` binaries into git reintroduces path-traversal or local deserialisation hazards. `tests/test_unx_p0_registries.py` rejects `..`, absolute paths, and invalid SHA-256 strings.
- **Unanchored task tags (`CWE-20`).** Accepting arbitrary task strings outside `unx-hf-tasks.json` (`tasks` + `nx_extensions`) breaks downstream capability routing and Hub export alignment.

## 5. Test history of the golden container test

`golden_container_corpus_matches_byte_for_byte` failed in two archived runs of 2026-12-08:
[`2026-12-08_044500Z_doc07-visible-changes_f5d52e9`](../../HistoryTest/runs/2026-12-08_044500Z_doc07-visible-changes_f5d52e9/RUN.md) and
[`2026-12-08_110000Z_nxm-v21-reader_fa2ceb9`](../../HistoryTest/runs/2026-12-08_110000Z_nxm-v21-reader_fa2ceb9/RUN.md). Both runs
say that the test failed the same way without the change they were checking.

- **What failed:** the test counted the tensors of the `SafeTensors-NX` file and found 3 where it expected 2.
- **Why:** since 2026-12-07 the writer fills the gap before a tensor with a tensor of zeros named `__nx_pad_<n>__`, so that
  every real tensor starts on a 4096-byte page. The test counted the filler as a real one.
- **What was changed on 2026-12-19:** the test counts real tensors only, and the expected values of `golden-nxm-v2-8-segment`
  were written again, because the segment that holds the `SafeTensors-NX` file grew from 4176 to 8208 bytes. The other
  entries stayed as they were.
- **Since then it passes,** for example in
  [`2026-12-19_231153Z_ci-local-replay_9561cb7`](../../HistoryTest/runs/2026-12-19_231153Z_ci-local-replay_9561cb7/RUN.md) and
  [`2026-12-22_122735Z_ci-clippy_bbbf458`](../../HistoryTest/runs/2026-12-22_122735Z_ci-clippy_bbbf458/RUN.md).
