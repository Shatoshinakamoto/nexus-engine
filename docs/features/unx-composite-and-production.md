# Feature Specification: `.nxm` v2.1 Composite Containers, Isolated Helper Backends & Model Production (`UNX-P2`..`UNX-P9`)

- **Document Path**: `docs/features/unx-composite-and-production.md`
- **Plan Tasks**: `UNX-CON-13`, `UNX-P2` (`.nxm` v2.1 composite container), `UNX-P3`..`UNX-P8` (isolated helper protocol, Offline Mode, multimodal task dispatch), `UNX-P9` (`.nxdataset` v1, `ProductionRecordV1`, speaker consent, EU AI Act Article 53 export)
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5, [`docs/specs/unx-composite-container-v2-1.md`](../specs/unx-composite-container-v2-1.md), [`docs/specs/unx-backend-protocol-and-isolation.md`](../specs/unx-backend-protocol-and-isolation.md), [`docs/specs/unx-model-production.md`](../specs/unx-model-production.md)

---

## 1. Overview

This feature set extends NEXUS Engine beyond single-file text models into verifiable multi-component `.nxm` v2.1 containers, isolated helper execution contracts, and auditable model production provenance:

1. **Native Dual-Payload `.nxm` v2 Compiler (`UNX-CON-13`)**: `crates/nexus-ollama/src/compile_nxm_v2.rs` compiles GGUF and safetensors models into 8-segment `.nxm` v2 files whose `SEG 2` stores packed `U8` native quantized payloads (`Ternary2Bit`, `Q8_0`, `Q4_0`) alongside F16 companion tensors and a `SEG 0` cosine/MSE fidelity report. `NexusEngine::load_universal` (`crates/nexus-runtime/src/engine.rs`) zero-copy decodes packed `SEG 2` tensors directly at load time.
2. **Additive `.nxm` v2.1 Composite Container (`UNX-P2`)**: `crates/nexus-ollama/src/composite_v21.rs` and `crypto_p256_jcs.rs` implement 4096-byte page-aligned multi-component bundles (`NXM21LOC` locator in Page 0 bytes `176..272`) with an RFC 8785 JCS canonical JSON directory, packed and linked payloads, SHA-256 payload Merkle roots, ECDSA P-256 identity-vs-location signatures (`FIPS 186-5`), and `create`, `verify`, `add-component`, `remove-component`, `relink`, `compact`, and `rollback` operations. Compose operations run from the command line (`nexus-ollama composite-create/add/remove/replace/rollback/compact/unpack/pipelines-export/pipelines-import/check-links`) and from `POST /v1/nexus/composites/operate` (`UNX-CMP-02`). Packed blobs can carry an optional parity section (`UNX-CON-11`): one XOR parity chunk per stripe of four chunks; any single damaged chunk per stripe is repaired in place from the parity and its intact neighbours, gated by the chunk's leaf digest and the blob's sha256, with the repair recorded in the ledger. A legacy `.nexus` v1 file can ride inside a composite as a bit-for-bit passthrough component (`UNX-CON-10`): stored unchanged, never transcoded, unpacked back out with the `.nexus` extension. Views onto parts of an all-in-one safetensors checkpoint (`UNX-CON-06`) are byte ranges of the same file — longest-prefix matched by tensor prefix, never a copy — and removal wording says exactly what happens to the bytes (`UNX-CON-07`). The named encoding registry with a size class and passthrough rule for every codec is surfaced (`UNX-FMT-12`). Every composite change records a capability diff on its ledger entry (`UNX-DET-08`): the capability surface is re-derived from the identity tables (components, bindings, pipelines) and the entry carries exactly which summary lines the generation added or removed — create, add, remove, replace, import, rollback, relink and compact all record it. File-set blobs (`UNX-CON-14`) make a sharded model or an ONNX model with external data one component: the set digest is the digest of the members' canonical concatenation, packed mode records per-member container offsets, linked mode keeps the folder view and verifies member by member. The directory superblock schema is versioned (`UNX-CON-09`): additive keys from future writers are ignored and known keys keep their meaning, while an unimplemented version refuses with the version named. Mask handling (`UNX-CON-12`) differs by format: plain v2 warns on a non-zero `encrypted_segments_mask`, v2.1 refuses it. Integrity states (`UNX-CON-04`) cover every container kind: composites verify end to end (`covered-verified`/`covered-failed`), legacy `.nexus` v1 files and unrecognised bytes honestly report `not-covered`. Ranged verification (`UNX-CON-05`) proves any byte range against the blob's RFC 6962 chunk tree using persisted leaf sidecars — only the covering chunks are hashed, and a tampered sidecar refuses before any blob byte is read. Verified, resumable downloads (`UNX-CMP-07`) land bytes in the component store through a persisted `.part` + state record: an interrupted download resumes at the recorded length after a prefix re-hash, a wrong byte is caught at resume or at finalize, and nothing is ingested unless the full sha256 matches the expected digest. One-step import (`UNX-CMP-04`) turns a Hub/Diffusers folder or an Ollama model into a composite: the detected layout's weight and tokenizer files become components with synthesized bindings, custom code and refuse-class layouts are refused, Ollama blob digests are re-verified against the manifest, and the licence text is kept as a component licence. The component store deduplicates by content digest, prunes only through an explicit caller-driven pass, validates binding and pipeline tables against role contracts on write and import, reports changed linked files as blocked until the user records acceptance, and exports and imports pipelines as data (`UNX-CMP-01`, `UNX-CMP-03`, `UNX-CMP-05`, `UNX-CMP-08`; `tests/nxm_cmp_batch_integration.rs`). Crash safety and bounded inspection are integration-tested in `tests/nxm_composite_v21_integration.rs` and `tests/nxm_con02_con03_integration.rs` (`UNX-CON-02`/`UNX-CON-03`): a corrupted active locator slot falls back to the previous generation, a torn page 0 is refused with "extension lost" (`UNX-SR-07`), dead trailing bytes and half-written directories never mislead the reader, inspection reads page 0 and the directory only within the fixed bound `PAGE_SIZE + 2 slots + MAX_DIRECTORY_BYTES`, and a locator demanding a directory beyond the cap is refused before allocation.
   - **The strict any-to-any rule (`UNX-CMP-09`, 2026-11-26)**: `strict_capability_surface` in `crates/nexus-runtime/src/capability_router.rs` (page 03 §9) computes the capability surface under the strict rule: **`any-to-any` appears only for a jointly trained component** - a single component whose own task is `any-to-any`, declared or derived (the binding half stays with the composite tables, `UNX-CMP-03`); **a router over separate models never produces it** - the surface carries the individual capabilities plus the composition note `orchestrated`, and even a declared `any-to-any` model inside a cascade is stripped so nobody mistakes the cascade for a jointly trained model. Unknown, empty and over-wide id sets (1..=64) are refused with the id named. Served on `POST /v1/nexus/router/surface` (management-guarded, runtime-only on the `UNX-API-14` surface). Three unit tests (the single joint model, the asr+llm+tts cascade that would look like any-to-any, the strip rule, the refusal edges) plus a live HTTP test (the cascade, the joint model, the strip, the unknown-id refusal); a static+behavioral Python mirror reports 10/10 checks.
   - **Prompt-help pipelines as pipeline data (`UNX-CMP-10`, 2026-11-26)**: `offer_prompt_help` in `crates/nexus-ollama/src/composite_v21.rs` (beside the role contracts) computes the prompt-help pipelines a composite **offers** - as real `CompositePipeline` rows (the `UNX-CMP-03` data shape, riding the `UNX-CMP-08` export/import machinery): `prompt-help-improve-a-prompt` (tokenizer joins the head of the chain when held, then the `llm`) is offered when the composite holds a language model (role `llm`); `prompt-help-describe-an-image` is offered only when the complete vision path is held (`vision-encoder` takes pixels, `mm-projector` gives embeddings to the `llm` that answers with text). **A composite that holds a language model and an image model offers both pipelines; one that lacks either does not** - and `prompt_help_refusals` names the missing component for every pipeline it does not offer. Every offered stage chain is component ids connected under the role contracts, so each offer passes the same `validate_composite_tables` rules the write path enforces and can be written straight into a generation. Served on `POST /v1/nexus/composites/prompt-help/plan` (management-guarded, runtime-only on the `UNX-API-14` surface; the table is bounded to 256 entries and hostile ids refused before planning). One unit test (both/lm-only/vision-only/neither, the offers validated against the tables, the export shape) plus a live HTTP test (both offered with the exact stage chains, the lm-only honest refusal, the vision-only neither, the hostile refusal); a static+behavioral Python mirror re-implements the offer and the stage-connect rule and reports 13/13 checks.
   - **Component role vocabulary (`AG-03`, 2026-11-26)**: `create`/`add-component` fail closed on a role outside `backbone | draft | adapter | mm-projector | tokenizer | data` (`COMPONENT_ROLES`, fixed error naming the allowed set); `verify` reports roles outside the vocabulary from older containers as informational `unknown-component-role:<id>:<role>` findings instead of failing, so pre-vocabulary containers keep verifying and nothing is silently trusted. `draft` is an assisted-generation companion shipped beside its backbone.
3. **Isolated Helper Protocol, Safety Gate & Offline Mode (`UNX-P3`..`UNX-P8`)**: `crates/nexus-runtime/src/backend_protocol.rs` enforces pre-opened `O_RDONLY` file-descriptor hand-off (`fd://<slot>`), refuses `S3` unsafe formats (`pickle`, `torchscript`, `keras-lambda`) and unsigned `S2` custom code (`UNX-SR-01`), defaults to `Offline Mode = true` (`GET/POST /v1/nexus/offline`, `DR-28`), and validates multimodal text, vision, image/video, and speech task contracts.
4. **Model Production & Provenance (`UNX-P9`)**: `crates/nexus-runtime/src/production.rs` builds deterministic `.nxdataset` v1 canonical archives, emits schema-valid `ProductionRecordV1` lineage records (`registry/schemas/unx-production-record.schema.json`), enforces explicit speaker consent on voice fine-tuning (`UNX-ETH-02`), and generates EU AI Act Article 53 training-data summary exports.

---

## 2. How it works

```mermaid
flowchart LR
  P[Components: LLM + Vision + LoRA + VAE] --> B[CompositeBuilder: Page 0 NXM21LOC + SEG 0..7]
  B --> J[RFC 8785 JCS Identity Envelope]
  J --> K[ECDSA P-256 Identity & Location Signatures]
  K --> V[CompositeNxmV21::verify + Schema Check]
  V --> G[Backend Safety Gate S0..S3 + Offline Mode]
  G --> H[Pre-opened O_RDONLY FD Hand-Off to Helper]
```

- **Identity vs. Location Signature Split (`UNX-CON-16`)**: Re-linking an external weight path (`POST /v1/nexus/composites/relink`) updates only `payloads[].external_relpath` and `location_signature`, leaving the component SHA-256 digests and cryptographic `identity_signature` untouched.
- **Derived Capabilities (`UNX-INV-05`)**: Both `.nxm` v2.1 composites and `POST /v1/nexus/format/verify` compute capabilities from structural roles and headers rather than static segment-count guesses.
- **Licence aggregation on the ledger (`UNX-CMP-06`)**: every ledger entry carries `license_aggregate` - the most-restrictive-wins union (`composite_v21::union_component_licenses` over the components' licences, stamped by `license_aggregate_of` at every generation change: create, add, remove, replace, relink, rollback, compact, parity enable/repair, pipeline import). A union over no licences reports `unknown` / `unknown-license` rather than a silent empty aggregate; a single family keeps its summary, mixed families become `composite(a AND b)`, and `non-commercial` or `unknown-license` strips `commercial-allowed` so restrictive flags always win. `verify_composite` continues to return the union plus role findings. The field is additive serde, so directories written before it stay byte-identical.
- **Conversion fidelity gate (`UNX-QA-12`, `UNX-GAP-20`)**: `registry/unx-fidelity-thresholds.json` (compiled into the runtime) sets per-policy thresholds for the mean weight cosine similarity the compiler measures; `crates/nexus-runtime/src/fidelity_gate.rs` holds a conversion below its threshold on both conversion paths - the output is removed and the failure names the threshold and the measured value - and commits a hold only with `accept_low_fidelity=true`, recording the acceptance (`hold-accepted`, threshold, measured, `accepted_by_user`) in the `UNX-CMP-11` lineage. Missing metrics hold and never pass; lossless policies are `not-applicable`; overrides can only tighten (stricter-of wins; out-of-range or NaN refused). The basis line states the honest limit: the numbers are provisional engineering defaults until the `UNX-QA-01` corpus produces task-level `UNX-D15` measurements - weight cosine is a diagnostic, not a task-level measure.
- **Desktop Integration**: `ModelsView` (`claude-ui/src/views/Models.tsx`) exposes the `Offline Mode` header switch (`DR-28`), Universal TagRecord Model Cards (`DR-01..DR-08`) with the `DR-03` **Unknown** badge & **Help classify** action (a `record.unknowns` containing `"tasks"` routes a person's note through `modelLabelSet`, staying "You said", never "Verified"), `ModelWorkshop` (`claude-ui/src/views/ModelWorkshop.tsx`) invokes `compositeCreate`, `compositeVerify`, and `productionRecordCreate` through native-confirmed `SENSITIVE_RUNTIME_ACTIONS`, the shell topbar keeps an always-visible Offline pill (`offlineGet`) beside the service pills, and the Connections view reads pasted `.p2pjoin` documents locally with the node parser's rules (`claude-ui/src/shared/p2p-join.ts` mirrored by `claude-rust/core/src/p2p_join.rs` through 26 parity fixture cases).

---

## 3. How it is secure

| Standard / Control | Threat Mitigated | Implementation |
|---|---|---|
| **NIST SP 800-53 SI-7 / FIPS 186-5 / CWE-347** | Forged or malleable ECDSA signatures and JSON key-order confusion | `crypto_p256_jcs.rs` enforces RFC 8785 JCS canonicalization, rejects duplicate JSON keys (`CWE-436`), enforces low-S `(r, s)` bounds (`1 <= s <= n/2`), and domain-separates `"nxm-v2.1-identity-sig-v1\0"` from `"nxm-v2.1-location-sig-v1\0"`. |
| **OWASP ASVS L2 V5.1 / CWE-502 (`UNX-SR-01`)** | Arbitrary code execution via `pickle`, `keras-lambda`, or untrusted `auto_map` Python | `evaluate_safety_gate` (`backend_protocol.rs`) hard-blocks `S3` formats and unsigned `S2` custom code with structured `RefusalCode` guidance (`DR-07`). |
| **CWE-22 / CWE-59 / CWE-367 (`UNX-SR-19`)** | Path traversal or symlink escape via linked composite payloads or `.nxdataset` TAR entries | `validate_safe_relpath` rejects absolute paths, Windows drive prefixes, and `..` segments; `ApprovedRoot` opens pre-verified `O_RDONLY` file descriptors so helpers never receive ambient filesystem paths. |
| **NIST SP 800-53 SC-7 (`UNX-SR-07`, `DR-28`)** | Silent outbound network calls during local inference | `OfflinePolicy` defaults `offline_mode = true` and blocks non-loopback egress unless explicitly toggled with native shell confirmation (`offlineSet`). |
| **CWE-798 / `UNX-ETH-02`** | Secret leakage in training recipes and unconsented voice cloning | `sanitize_hyperparameters` refuses credential-like keys/tokens (`sk-`, `ghp_`, `hf_`, `AKIA`), and `build_production_record` refuses speech fine-tuning without a validated `speaker_consent_id`. |

---

## 4. How to use it

```bash
# Compile a GGUF or safetensors model into a dual-payload .nxm v2 container (UNX-CON-13)
nexus-ollama compile-nxm model.gguf --output model.nxm --policy ternary-hybrid

# Verify a .nxm v2.1 composite container's JCS directory, ECDSA P-256 signature & linked payloads
nexus-ollama composite-verify bundle.nxm --verify-linked

# Runtime HTTP endpoints (loopback 127.0.0.1:11436)
curl -s http://127.0.0.1:11436/v1/nexus/offline
curl -s -X POST http://127.0.0.1:11436/v1/nexus/composites/verify -H 'Content-Type: application/json' \
  -d '{"file":"bundle.nxm","verify_linked":true}'
curl -s http://127.0.0.1:11436/v1/nexus/production/records
```

In **NEXUS Desktop**, open **Models -> Convert / Fuse / Compose** to build and verify `.nxm` v2.1 composites or record a `UNX-P9` production lineage manifest.

---

## 5. Dependencies

- Workspace Rust crates: `nexus-ollama`, `nexus-detect`, `nexus-runtime`, `sha2` (`FIPS 180-4`), `serde_json`, `hex` (zero new external crate dependencies added; ECDSA P-256 and RFC 8785 JCS are self-contained in `crypto_p256_jcs.rs`).
- Schemas: `registry/schemas/unx-container-directory.schema.json` and `registry/schemas/unx-production-record.schema.json`.

---

## 6. Limitations

- Helper process OS sandboxes (`seccomp-bpf` + user namespaces on Linux, Job Objects + AppContainer on Windows) are enforced through `BackendIsolationProfile` contracts and verified by the `UNX-P0` Linux isolation test (`tests/test_unx_p0_specifications.py`), while live third-party `llama.cpp` / `onnxruntime` / `diffusers` binaries are external opt-in helpers rather than bundled inside the repository.
- Hardware tok/s and diffusion step timings depend on installed GPU drivers and real checkpoints; no synthetic fixture claims empirical model quality or speed.

---

## 7. Troubleshooting

- **`composite-verify` reports `does not carry an NXM21LOC v2.1 composite locator`**: The `.nxm` file is a single-model `.nxm` v2 container (`UNX-CON-13`), not a multi-component `.nxm` v2.1 bundle; use `nexus-ollama inspect <file.nxm>` instead.
- **`UNX_REFUSE_VOICE_CONSENT_MISSING`**: Speech `fine-tune` production records require a non-empty `speaker_consent_id` matching `[A-Za-z0-9._-]{4,128}`.
- **`UNX_REFUSE_UNSAFE_PICKLE`**: Convert PyTorch `.pt`/`.ckpt` weights to `.safetensors` in an offline sandboxed environment before importing into NEXUS.
