# UNX Tag Record & Taxonomy Versioning Specification (`UNX-DOC-02`, `UNX-TAX-07`, `UNX-SEC-01`)

**Status:** Merged `UNX-P0` specification (2026-11-24).

**Schema:** [`../../registry/schemas/unx-tag-record.schema.json`](../../registry/schemas/unx-tag-record.schema.json).

**Related registries:** [`../files/unx-taxonomy-and-format-registries.md`](../files/unx-taxonomy-and-format-registries.md).

---

## 1. Purpose & Scope

Every model artifact inspected by NEXUS Engine — a standalone file (`component`), a sharded/sidecar repository (`group`), or a unified multi-modal `.nxm` (`composite`) — is described by a deterministic **Tag Record** (`tag_record_version = 1`).

1. **Intrinsic only (`UNX-G1`, `UNX-SR-11`).** A Tag Record stores facts determined from bytes, headers, and component bindings. Machine-dependent execution state (`available`, `no-runtime`, `blocked`, `unverified`, `verified` probe receipts) and user-edited labels live in a separate local SQLite/JSON overlay keyed by subject `sha256`, never inside a shared `.nxm` container.
2. **Zero local leakage (`UNX-SR-11`, `CWE-200`).** Absolute paths, usernames, hostnames, and raw trainer strings (`ss_dataset_dirs`, `quantize.imatrix.file`) are forbidden in Tag Records.
3. **Structure outranks claims (`UNX-SR-09`, `CWE-345`).** Intrinsic trust levels rank `derived > declared > guessed`. When levels disagree, the higher level wins and the losing claim is preserved in `disagreements[]`. `verified` exists only in the local status overlay after an opt-in conformance probe (`04-automatic-detection-and-tagging.md` §8) and expires whenever the backend binary or version changes.

---

## 2. Canonical Document Structure

Validated by [`registry/schemas/unx-tag-record.schema.json`](../../registry/schemas/unx-tag-record.schema.json):

| Field | Type | Constraints & Semantics |
|---|---|---|
| `tag_record_version` | integer | Fixed at `1` for this major schema. |
| `taxonomy` | `{nx, hf_tasks}` | Versions of the NEXUS taxonomy (`1.0.0`) and `@huggingface/tasks` (`0.22.27`). |
| `rule_pack` | `{version, sha256}` | Version and 64-hex SHA-256 of the declarative rule pack (`UNX-DET-05`). |
| `subject` | `{kind, id, display_name, location?}` | `kind` $\in$ `{"component","group","composite"}`; `id` = `sha256:<64hex>`; `display_name` stripped of control and bidi characters (`UNX-SR-10`, $\le 128$ chars). |
| `modality` | `{in[], out[]}` | Drawn from the 15 modality tokens (`text`, `image`, `audio`, `video`, `3d`, `vector`, `score`, `labels`, `boxes`, `mask`, `depth`, `keypoints`, `table`, `timeseries`, `action`). |
| `subject.location` | optional | Where the model lives (`UNX-DET-16`): `local` (this machine), `upstream-local` (another store on this machine) or `remote` (registry entry, bytes not on disk). Absent means `local`. A `remote` record is always provider-declared: validation refuses `derived` trust on it, and a remote model never makes a local composite `available` (the composite store refuses a *required* remote component). |
| `tasks` | array | Hub `pipeline_tag` id or `nx:` extension (`UNX-TAX-01`), optional `subtask`, `trust` (`derived`/`declared`/`guessed`), optional `confidence` $\in [0, 1]$, optional `completeness` (`complete`/`incomplete`) + `missing_roles[]`, and non-empty `evidence[]`. |
| `features` | array | Intrinsic capability flags (`tools`, `thinking`, `vision`, `chat`, etc.) from `registry/unx-features-and-roles.json`. Environmental features (`streaming`, `batching`, `lora-hot-swap`) are **excluded** from stored Tag Records. |
| `roles` | array | `{component: "sha256:...", role, trust}` referencing role contracts in `registry/unx-features-and-roles.json` (`UNX-TAX-03`). |
| `architecture` | object | `arch:<family>` (`arch:unknown` when unrecognised, `UNX-INV-10`), `base:<group>` (`base:unknown` or `base:none`), optional `structural_class`, `params`, `layers`, `width`, `context`, and `derived_from[]` lineage relations. |
| `format` | `{container, encoding, safety_class}` | `container` from `registry/unx-formats.json`, `encoding`, and `safety_class` $\in$ `{"S0","S1","S2"}`. |
| `governance` | object | `license`, `license_flags[]`, `integrity` (`not-covered`, `digest-pending`, `digest-verified`, `signature-verified`, `unsigned`, `mismatch`), `provenance`, and optional `sensitive[]`. |
| `resources` | object | Optional header-derived `total_bytes`, `estimated_ram_bytes`, `native_resolution`, `sample_rate_hz` (always labelled as estimates in UI, `UNX-DET-13`). |
| `usage` | object | Optional usage hints, all declared (`UNX-TAX-09`): `trigger_words`, `native_resolution`, `prediction_type`, `recommended` settings, and `source` naming the metadata key or convention that supplied each hint (e.g. `modelspec.resolution`, `comfyui filename convention`). Never inferred from weights. |
| `declared` | object | Optional declared descriptive metadata (`UNX-FMT-03`): `languages` (`general.languages`), `base_models` (`general.base_model.*.name`) and `size_label` (`general.size_label`), display-safe, at most 32 entries per list. A claim exactly as the file states it — never derived trust — and omitted when the file declares none. |
| `disagreements` | array | `{layer, winner, loser, reason}` whenever structural derivation overrides declared metadata. |
| `unknowns` | array | Explicit list of undetermined dimensions (for example `["languages", "prediction_type"]`, `UNX-INV-10`). |
| `generated_at` | RFC 3339 UTC | Timestamp `YYYY-MM-DDTHH:MM:SSZ`. |

---

## 3. Taxonomy Versioning & Deprecation Process (`UNX-TAX-07`)

1. **Semantic versioning of `taxonomy.nx` (`MAJOR.MINOR.PATCH`).**
   - `PATCH`: Typo fixes in descriptions or new rule-pack evidence mappings with zero vocabulary changes.
   - `MINOR`: Additive task extensions (`nx:*`), new roles, new intrinsic features, new `arch:*` or `base:*` ids, or newly upstreamed `@huggingface/tasks` ids. Existing Tag Records remain valid.
   - `MAJOR`: Any structural change to `unx-tag-record.schema.json` requiring `tag_record_version` increment.
2. **Deprecation lifecycle (never silent deletion).**
   - A retired `nx:*` task, feature, or role id is marked `"deprecated_since": "<version>"` and `"replaced_by": "<id>"` in its registry file for at least **two minor releases** before any writer stops accepting it in legacy imports.
   - Readers continue recognising deprecated ids indefinitely and emit both the legacy id (as an alias) and `replaced_by` during re-derivation (`Stage 8`).
   - When Hugging Face upstream promotes a concept covered by `nx:<name>` to an official `pipeline_tag`, the next phase refresh (`UNX-G2`) maps `nx:<name>` $\to$ `<hub_id>` automatically.
3. **Compatibility aliases (`UNX-INV-05`).**
   - All 11 legacy NEXUS capability strings (`native-nexus`, `1.58-bit-ternary`, `mmap-streaming`, `safetensors-nx`, `mamba-ssm`, `sliced-execution`, `text`, `self-growing`, `cell-major`, `streaming`, `vision`) remain valid derived aliases computed from the Tag Record when and only when structurally true for that artifact.

---

## 4. Threat-Model Review (`UNX-SEC-01`)

| STRIDE Threat | Attack Vector | Mitigating Control in Spec | Standard / Rule |
|---|---|---|---|
| **Spoofing** | Malicious model file embeds `"trust": "verified"` or `"safety_class": "S0"` inside an embedded `tag_record` in `.nxm` | Schema forbids `"verified"` inside stored `tasks[].trust`; composite readers treat embedded `tag_record` as untrusted `declared` claims, re-derive format/safety/roles from blob bytes, and can only tighten `safety_class` | `UNX-SR-09`, `CWE-345`, `NIST SP 800-53 SI-7` |
| **Tampering / XSS / Prompt Injection** | Model card or GGUF `general.name` contains RTL overrides (`U+202E`), ANSI escapes, HTML, or agent prompt-injection text | `display_name` and `evidence[].saw` enforce strict length caps (`128` / `256` bytes), strip C0/C1 control and Unicode bidi characters (`UNX-SEC-12`), and are never interpolated into LLM prompts | `UNX-SR-10`, `CWE-79`, `CWE-451`, `CWE-1427`, `OWASP ASVS V5.3` |
| **Information Disclosure** | Tag Record exported in a composite leaks `/home/<user>/datasets/...` from kohya `ss_dataset_dirs` or GGUF source paths | `additionalProperties: false` across all objects; no path fields exist in `TagRecord`; trainer path metadata is stripped before Stage 7 | `UNX-SR-11`, `UNX-SR-25`, `CWE-200`, `CWE-532` |
| **Denial of Service** | Crafted header generates millions of tags or deeply nested `evidence` objects | Bounded array counts, fixed nesting depth ($\le 4$), and total `tag_record` byte cap ($\le 256\text{ KiB}$) enforced prior to JSON parsing | `UNX-SR-03`, `CWE-400`, `NIST SP 800-53 SC-5` |
