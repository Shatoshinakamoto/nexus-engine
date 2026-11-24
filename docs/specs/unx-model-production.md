# UNX Model Production, Canonical Dataset & Modification Record Specification (`UNX-DOC-11`, `UNX-CON-17`, `UNX-SEC-01`)

**Status:** Approved `UNX-P0` specification (2026-11-24; implemented in `UNX-P9` after `UNX-P3` gate).  
**Owner decisions applied:** `UNX-D11`–`UNX-D18`.  
**Schema:** [`../../registry/schemas/unx-production-record.schema.json`](../../registry/schemas/unx-production-record.schema.json).

---

## 1. Scope & Governance Rules (`UNX-D11`–`UNX-D18`)

1. **Isolated wrapped tools, never bundled copyleft (`UNX-D11`, `UNX-D13`).** NEXUS orchestrates user-installed tools (`TRL` + `PEFT` reference for text; `kohya sd-scripts` / `Diffusers` / `musubi-tuner` / `AI Toolkit` for image & video; `Piper` for speech; `mergekit` for merges; pinned `llama.cpp` + `nexus-ollama compile` for calibrated quantisation/conversion) as headless isolated production backends (`UNX-SR-24`). Copyleft tools (`AGPL`/`GPL`/`LGPL`) are never bundled, linked, or started with web UIs.
2. **Modality order & exclusions (`UNX-D12`, `UNX-D14`).** Text first, then image & video, then speech. Voice-conversion training (`RVC`, `Applio`) is **out of scope** for `UNX-P9`.
3. **Zero pickle resume (`UNX-D18`, `UNX-SR-20`).** Production jobs accept `S0` inputs only and resume strictly from `.safetensors` state written and digested by this NEXUS installation. Any pickle checkpoint (`.pt`, `.pth`, `.ckpt`, `optimizer.pt`, foreign or own) is refused; published base `.ckpt` weights must first pass through the offline tensor-extractor sandbox (`08-security-and-supply-chain.md` §6).
4. **Task-level evaluation gate (`UNX-D15`, `UNX-QA-10`, `UNX-QA-12`).** Every output is evaluated on the same task-level suite as its base model before entering `available` status:
   - **Text:** held-out perplexity ($\Delta \text{PPL}$) and KL divergence of token logit distributions on a fixed evaluation set (weight cosine is recorded as a diagnostic only).
   - **Image / Video:** fixed prompt + seed set with FID/CLIP-score / LPIPS delta and safety-checker pass.
   - **Speech:** Word Error Rate (`WER`) via `asr` round-trip and Real-Time Factor (`RTF`) on a licensed reference set.
5. **Modification record on every export (`UNX-D16`, `UNX-SEC-21`).** Exporting any produced component emits a sidecar `<name>.modification-record.json` summarising base digests, dataset digests & licences, recipe digest, evaluation delta, and the verbatim informational quote of the European Commission's indicative one-third training-compute guidance (`08-security-and-supply-chain.md` §8) with source and date, computing **no** ratio and claiming **no** legal compliance.

---

## 2. Canonical `.nxdataset` Format & Ledger Export (`UNX-FMT-17`, `UNX-FMT-19`, `UNX-D17`)

All imported training/calibration layouts (`messages` JSONL, preference `{prompt, chosen, rejected}` JSONL, Alpaca/ShareGPT JSON, Parquet, CSV, image/video + `.txt` captions, Diffusers `metadata.jsonl`, Piper `metadata.csv` + WAVs) normalise into an append-only, content-addressed **`.nxdataset` v1** directory in the private local store:

- `manifest.json`: `{nxdataset_version: 1, modality, row_count, spdx_license, license_flags[], origin_trust, contains_personal_data: bool, consent_record_id?, sha256}`
- `rows.jsonl`: UTF-8 JSON Lines (`<= 1 MiB` per row; total decompression ratio capped at `20x`, `UNX-SR-21`), where every referenced media `rel_path` is a plain relative path inside `media/` verified by SHA-256 (`UNX-SR-04`). Dataset loading scripts (`.py`), pickle/object `.npy` files, symlinks, and `..` segments are rejected fail-closed (`GHSA-379c-qx7v-6h59` / `UNX-SR-21`).
- **Opt-in ledger export (`UNX-D17`, `UNX-FMT-19`):** Only user-selected `NxDatasetLedger` rows with a known SPDX licence, accepted `origin_trust`, and zero secret-scanner matches (`SecretRedactor` / `UNX-SR-16`) can be exported into a `.nxdataset`. Deleting a source ledger row later marks every `.nxdataset` containing it `withdrawn` (blocking new jobs) and flags every component trained on it for user quarantine.

---

## 3. Container `productions` Section & Limits (`UNX-CON-17`)

Inside an `.nxm` v2.1 Extension Directory (`identity.productions[]`), each produced component has one **Production Record** validated by [`registry/schemas/unx-production-record.schema.json`](../../registry/schemas/unx-production-record.schema.json):

1. **Sanitised recipes & evaluation reports as blobs by digest (`UNX-SR-11`, `UNX-SR-25`).**
   - Raw tool configs (`mergekit_config.yml`, `Axolotl` YAML, `kohya` TOML) stay in the private local store only.
   - NEXUS generates a sanitised JSON recipe where every local path is replaced by `sha256:<content_digest>` (never a hash of the path string itself, `UNX-D16`) and stores both the sanitised recipe and full evaluation report as content-addressed blobs (`recipe_blob_sha256`, `evaluation_report_blob_sha256`).
2. **External datasets referenced by digest & licence only.** Datasets never enter a shared `.nxm` container (`UNX-SR-25`); `datasets[]` records `{sha256, role, spdx_license, private_data}` only.
3. **Hard limits:** `<= 512` records per composite; `<= 32` parent components and `<= 32` dataset references per record; `recipe` blob `<= 1 MiB`; `evaluation_report` blob `<= 4 MiB`.
4. **Survival across compaction & relink:** Because `productions[]` resides in `directory.identity` (`UNX-CON-16`) and links to `ledger_generation` + `output_component_sha256`, relinking external files and compacting unreferenced extents keep every production record intact while keeping `recipe_blob_sha256` and `evaluation_report_blob_sha256` pinned as referenced blobs.
5. **Licence union & conflict gate (`UNX-SR-22`, `UNX-CMP-12`).** `inherited_license_flags` is the strict set-union of all `parents[]` and `datasets[]` restriction flags (`non-commercial`, `share-alike`, `rail`, `use-restrictions`, `attribution`, `unknown`). Any `"unknown"` or conflicting licence blocks `.nxm` export until an explicit operator decision is logged.

---

## 4. Validated Example Production Records (`UNX-DOC-11`)

All four canonical modalities/kinds below are machine-validated against `unx-production-record.schema.json` in `tests/test_unx_p0_specifications.py`:

1. **Text LoRA Adapter (`job_kind = "adapter"`, `modality = "text"`):** `trl-peft` `0.15.2` (`Apache-2.0`, `user-installed-isolated`) on `TinyLlama` (`Apache-2.0`) + OASST2 slice (`Apache-2.0`), measured via `heldout_perplexity` (`base_score: 8.42`, `output_score: 7.91`).
2. **Deterministic Model Merge (`job_kind = "merge"`, `modality = "text"`):** `mergekit` `0.0.5.1` (`LGPL-3.0-only`, `user-installed-isolated`, offline mode) merging two `Apache-2.0` parents with path-scrubbed `recipe_blob_sha256`.
3. **Calibrated Native Quantisation (`job_kind = "quantize"`, `modality = "text"`):** `nexus-ollama` `0.1.0` (`MIT OR Apache-2.0`, `bundled-permissive-native`) with `calibration-set` + `importance-matrix`, reporting task-level `kl_divergence_nats` (`0.041`) alongside `weight_cosine_diagnostic` (`0.972`).
4. **Consented Speech Voice Fine-Tune (`job_kind = "fine-tune"`, `modality = "speech"`):** `piper-train` `1.2.0` (`GPL-3.0-or-later`, `user-installed-isolated`) from sandbox-converted `.safetensors` base weights + consented speaker dataset (`consent_record_ids: ["consent-spk-20261124a"]`), measured via round-trip `wer_pct` (`base_score: 6.8`, `output_score: 5.4`).

---

## 5. Threat-Model Review (`UNX-SEC-01`)

| STRIDE Threat | Attack Vector | Mitigating Control in Spec | Standard / Rule |
|---|---|---|---|
| **Elevation of Privilege (Config / Checkpoint RCE)** | Imported `Axolotl` YAML or `LLaMA-Factory` config injects `trust_remote_code: true`, custom plugin paths, or `resume_from_checkpoint: evil.pt` (`CVE-2025-53002`) | NEXUS generates tool configs from an allow-listed schema; refuses `trust_remote_code`, plugin keys, and any pickle checkpoint (`UNX-D18`) | `UNX-SR-20`, `CWE-502`, `CWE-94` |
| **Tampering (Dataset Traversal / Bomb)** | Malicious dataset `metadata.jsonl` sets `"file_name": "../../.bashrc"` (`GHSA-379c-qx7v-6h59`) or zip-bomb shard | `.nxdataset` intake enforces `UNX-SR-04` path confinement, `20x` decompression ratio cap, symlink refusal, and `datasets >= 5.0.1` | `UNX-SR-21`, `CWE-22`, `CWE-409` |
| **Information Disclosure (Privacy / Path Leak)** | Exported LoRA or `.nxm` leaks `/Users/alice/voice_samples` or memorized private ledger turns | Raw configs stay private; `ss_dataset_dirs` / `imatrix.file` stripped (`UNX-SR-25`); ledger rows require secret scan + opt-in row selection (`UNX-D17`); `private_data: true` adds `sensitive:trained-on-private-data` export confirmation | `UNX-SR-11`, `UNX-SR-16`, `UNX-SR-25`, `CWE-200`, `CWE-359` |
| **Repudiation / Impersonation** | Unconsented voice fine-tune or unlabelled non-commercial derivative distributed as permissive | Voice/likeness jobs require local `consent_record_ids` (`UNX-SEC-18`); `inherited_license_flags` unions all parent + dataset restrictions (`UNX-SR-22`); every export writes a modification record (`UNX-D16`) | `UNX-SR-22`, `UNX-SR-23`, `NIST SP 800-53 AU-10` |
