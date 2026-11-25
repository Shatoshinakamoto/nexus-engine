# `registry/unx-*.json` & `registry/schemas/*.schema.json` — UNX Taxonomy, Format, Licence, and Schema Registries (`UNX-DOC-03`, `UNX-DOC-09`, `UNX-TAX-03`)

**What these files are, where they live, and what reads them.**

| File | Purpose | Read by |
|---|---|---|
| `registry/unx-formats.json` | Declarative recognition rules, safety classes (`S0`/`S1`/`S2`), support tiers (`T1`–`T4`), and default actions (`native-or-link`, `link-passthrough`, `inspect-only`, `convert-in-sandbox`, `refuse-with-guidance`) for 33 model/archive/dataset formats (`UNX-DOC-09`). | `tests/test_unx_p0_specifications.py`, `crates/nexus-detect` (compiled in with `include_str!`; the sniffer of `UNX-DET-02` since 2026-11-25, so an edit takes effect at the next build), and planned `UNX-FMT-16`. |
| `registry/unx-features-and-roles.json` | 26 intrinsic features, 5 environmental features, and 62 component roles across all 6 role groups (`text`, `vision-input`, `image-video`, `speech-audio`, `glue`, `production`), each role specifying `inputs[]`, `outputs[]`, `must_match[]`, and `pipeline_bindable` (`UNX-TAX-03`). | `tests/test_unx_p0_specifications.py`, `crates/nexus-detect` (compiled in; the Tag Record writer of `UNX-DET-07` allow-lists features and roles from it since 2026-11-25), and planned `UNX-P1`/`UNX-P2` compatibility & binding checker (`UNX-DET-06`, `UNX-CMP-03`). |
| `registry/unx-license-flags.json` | SPDX / Hub licence identifier mapping to restriction flags (`permissive`, `commercial-allowed`, `non-commercial`, `share-alike`, `attribution`, `use-restrictions`, `rail`, `copyleft`, `unknown`), plus seed `arch:*` (`27`) and `base:*` (`14`) identifiers (`UNX-DOC-03`). | `tests/test_unx_p0_specifications.py`, `crates/nexus-detect` (compiled in; the Tag Record writer maps licences and allow-lists `arch:*` and `base:*` since 2026-11-25), and planned `UNX-P1`/`UNX-P2` licence aggregator (`UNX-SEC-09`, `UNX-CMP-06`). |
| `registry/schemas/unx-tag-record.schema.json` | JSON Schema (Draft 2020-12) for intrinsic Tag Records (`UNX-DOC-02`). | `tests/test_unx_p0_specifications.py`, and `crates/nexus-detect/tests/tag_records.rs` (field lists; sample records validated with an external validator) for `UNX-DET-07` since 2026-11-25. |
| `registry/schemas/unx-formats.schema.json` | JSON Schema validating `registry/unx-formats.json` (`UNX-DOC-09`). | `tests/test_unx_p0_specifications.py`. |
| `registry/schemas/unx-container-directory.schema.json` | JSON Schema for `.nxm` v2.1 Extension Directories (`identity` vs `location` split, `UNX-CON-01`, `UNX-CON-16`). | `tests/test_unx_p0_specifications.py` and `UNX-CON-02`/`03`. |
| `registry/schemas/unx-production-record.schema.json` | JSON Schema for `identity.productions[]` records (`UNX-DOC-11`, `UNX-CON-17`). | `tests/test_unx_p0_specifications.py` and `UNX-CMP-12`. |

---

## 1. Entry-by-Entry Governance Rules (Added 2026-11-24)

1. **`registry/unx-formats.json` (`33` entries, requested by `UNX-DOC-09`, 2026-11-24):**
   - **Native & Passthrough `S0` (`13` entries):** `nexus-v1`, `nxm-v2`, `safetensors-nx`, `gguf`, `safetensors`, `ggml-legacy`, `numpy-npy`, `flax-msgpack`, `transformers-repo`, `diffusers-folder`, `dduf-archive`, `sentence-transformers`, `peft-adapter-safe`, `mistral-native`, `ctranslate2-folder` (`15` total `S0`).
   - **Bounded Graph / Binary `S1` (`7` entries):** `onnx`, `ort`, `tflite`, `executorch-pte`, `openvino-ir`, `fasttext-bin`, `ncnn-param`. May reach `T2` only inside an isolated backend (`UNX-SR-07`).
   - **Code-Carrying / Opaque `S2` (`11` entries):** `numpy-npy-object`, `transformers-custom-code`, `pytorch-zip-pickle`, `pytorch-legacy-tar`, `pickle-raw-or-joblib`, `keras-hdf5-or-v3`, `tf-savedmodel`, `nemo-archive`, `sb3-zip`, `tensorrt-engine`, `llamafile-ape`. **Invariant:** every `S2` entry must have `planned_tier == "T4"`, `default_action` $\in$ `{"convert-in-sandbox", "refuse-with-guidance"}`, and a non-empty plain-English `guidance` message (`UNX-D5`, `UNX-SR-01`).
2. **`registry/unx-features-and-roles.json` (`62` roles, `31` features, requested by `UNX-TAX-03`, 2026-11-24):**
   - Every role declares typed logical `inputs[]`, `outputs[]`, and `must_match[]` compatibility invariants enforced by `UNX-DET-06`.
   - All `5` `production` roles (`training-set`, `calibration-set`, `importance-matrix`, `production-recipe`, `optimizer-state`) and legacy `hypernetwork` set `"pipeline_bindable": false` so they can never be wired into an inference graph.
3. **`registry/unx-license-flags.json` (`17` licences, `27` `arch:*`, `14` `base:*`, requested by `UNX-DOC-03`, 2026-11-24):**
   - Unknown or free-text licences map to `"id": "unknown"` with `"flags": ["unknown"]`, which blocks composite export until an operator records a licence decision (`UNX-SR-22`).
   - Both `arch:unknown` and `base:unknown` are mandatory entries so unrecognised models never fall back silently to `arch:llama` (`UNX-INV-10`).

---

## 2. How to Safely Add, Change, or Remove Entries

- **Adding a format, role, feature, architecture, or licence:** Append a new JSON object with `[L]` or `[R]` evidence cited in the PR description, run `python3 -m unittest tests/test_unx_p0_specifications.py`, and follow semantic minor versioning in `docs/specs/unx-tag-record.md` §3 (`UNX-TAX-07`).
- **Relaxing a safety class or licence restriction:** Requires explicit **owner approval** and a dated entry at the top of `docs/SECURITY-LOG.md` (`08-security-and-supply-chain.md` §5).
- **Removing an identifier:** Forbidden without the two-minor-release `"deprecated_since"` / `"replaced_by"` cycle (`UNX-TAX-07`).

---

## 3. Security Risks of Misconfiguration

- **Classifying an `S2` format as `S0`/`S1` (`CWE-502`, `UNX-SR-01`).** Would allow code-carrying checkpoints into in-process readers or non-sandboxed backends. `tests/test_unx_p0_specifications.py` enforces `S2 => T4` and non-link actions automatically.
- **Marking a `production` role `pipeline_bindable: true` (`CWE-20`).** Could expose raw datasets or optimizer checkpoints to runtime serving pipelines.
- **Omitting `"non-commercial"` or `"share-alike"` flags in `unx-license-flags.json`.** Would cause composite licence aggregation (`UNX-CMP-06`) to under-report downstream legal restrictions.
