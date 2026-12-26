# Native production backends: merge, LoRA merge, quantise, train, fine-tune

## 1. Overview

Until 2026-11-28 the engine accepted merge, quantise and training jobs and then ended them as `failed` with "no
reviewed production backend is available in this build". The `produce_*` functions that looked like a backend wrote a
small JSON file and attached constant scores (finding `RRB-W3-01` / F1 in
[`qa/real-run/w3-merge.md`](../qa/real-run/w3-merge.md)). This feature replaces that with **real compute inside
`nexus-runtime`**, on the bundled tool `nexus-native 0.1.0` (canonical verbs in [`building-from-existing-models.md`](building-from-existing-models.md): **Merge** [`merge`/`fuse`], **Fold LoRA** [`lora-merge`], **Quantise** [`quantize`], **Train LoRA** [`fine-tune`]):

| Op | What it does | Public reference |
|---|---|---|
| `merge` | `linear`, `slerp`, `ties`, `dare` (DARE-linear) of two same-architecture `.safetensors` checkpoints (TIES and DARE take a base as a third input) | mergekit method definitions; the NumPy oracle `research/merge-reference/merge_reference.py` |
| `fuse` | `linear`, `ties`, `dare` of **2 to 8** models with one weight each, `slerp` of two; inputs all `.safetensors` (single file or sharded `*.safetensors.index.json`) or all GGUF (`.gguf` files and Ollama `sha256-*` blobs, any type the bundled dequantiser reads, e.g. Q4_K_M, Q8_0, F16); output in the same family. Route: `POST /v1/nexus/jobs/fuse` (added 2026-11-29, mock audit MA-05/MA-11) | mergekit method definitions; with two models the arithmetic is the `merge` op's, tensor for tensor |
| `lora-merge` | folds a PEFT-style LoRA adapter into its base, `W' = W + scale * (alpha / r) * B A` | Hugging Face PEFT `merge_and_unload` |
| `quantize` | `f16`, `q8_0`, `q4_0`, `ternary-hybrid`, `ternary-all` through the bundled compiler, then the `UNX-QA-12` fidelity gate | llama.cpp ggml Q8_0 / Q4_0 block layouts |
| `train` | trains a small one-hidden-layer ReLU classifier on a numeric JSONL dataset | PyTorch `nn.Linear`, cross-entropy, SGD with momentum |
| `fine-tune` | trains a LoRA adapter (PEFT key names) on a frozen base MLP; the adapter can then be folded back with `lora-merge` | PEFT LoRA (A random, B zero) |

Every result is **measured**, then **gated**. A merge that is far from its parents, a quantisation below its
threshold, a training run that does not beat the majority-class baseline, or an adapter that does not fit its base
fails the job, removes the output and leaves no production record. Nothing is a constant.

**Scope, stated plainly.** `train` and `fine-tune` are a small CPU trainer for classifier heads and study-sized
models (the W3 digits-study class). They are not an LLM fine-tuner; LLM-scale training stays with the reviewed
user-installed tools (TRL / PEFT / unsloth) on `POST /v1/nexus/jobs/production`. The mergekit-only methods (`nuslerp`, `della`, `breadcrumbs`, `model-stock`, `arcee-fusion`,
`passthrough`, `dare-ties`, `task-arithmetic`) are not implemented natively: the native merger refuses them
(`method-not-supported-by-native-backend`) rather than approximate them.

**Connector training (`UNX-RUN-34`, added 2026-11-28).** `connector_native.rs` trains a projector (two-layer ReLU
MLP, `multi_modal_projector.linear_1/2` tensor names) or an adapter (low-rank `scale * B (A x)`, PEFT `lora_A` /
`lora_B` names) on the CPU from precomputed pairs, one `{"x": [encoder feature], "t": [target embedding]}` per line.
It does not run the encoder or the language model: both are bound to the connector by digest, the real digest must
equal the declared one, and both must be valid safetensors. The gate measures held-out mean cosine (every fifth
row): it must be at least 0.5 (a caller can only raise it with `min_cosine`), improve on the untrained start and beat
the constant mean-target baseline by 0.05, otherwise the job fails and the output is removed.

## 2. How it works

```mermaid
flowchart LR
  R[POST /v1/nexus/jobs/native<br/>or /jobs/merge, /jobs/quant-convert with native options] --> G[submit gates: confirmation, pinned tool,<br/>digests, caps, input files]
  G --> J[(job record UNX-RUN-20)]
  J --> V[runner: re-validate, hash each input,<br/>compare to declared digest]
  V --> C[blocking thread: merge_native / lora_native /<br/>quantize_native / train_native]
  C --> M[measured report]
  M --> Q{quality gate}
  Q -- pass --> P[production record UNX-PRO-01<br/>+ result.json]
  Q -- hold --> X[output removed, result.json keeps numbers,<br/>job failed with the gate reason]
```

| File | Role |
|---|---|
| `crates/nexus-runtime/src/native_io.rs` | validated input paths, F32/F16/BF16 codecs, cosine, deterministic streaming `.safetensors` writer that hashes what it writes |
| `merge_native.rs` | the four merge kernels and a NumPy-compatible PCG64 generator for the DARE mask |
| `lora_native.rs` | PEFT adapter folding with f64 accumulation and a measured agreement with the exact result |
| `quantize_native.rs` | wraps the bundled `nexus-ollama` compiler, reads its measured fidelity, applies the gate, writes the lineage entry |
| `train_native.rs` | dataset loader, seeded MLP trainer, LoRA fine-tune, held-out evaluation |
| `native_work.rs` | the `NativeJob` work order, the runner, the gates, the production record and `result.json` |
| `production_job.rs` | `submit_production_job_with` attaches a work order to the existing production job; the runner dispatches to `native_work` |

**Routes** (all management routes: the token and origin rules of `UNX-API-06` / `UNX-API-16` apply):

| Route | Purpose |
|---|---|
| `POST /v1/nexus/jobs/native` | start any native job. Body: `job` (`{"work": {"op": ..., ...}, "parent_licenses": [...]}`), `recipe_blob_sha256`, `input_digests` (SHA-256 of each input file, in the order the op lists them), `output_name`, optional `caps`, `device`, `confirmed` |
| `POST /v1/nexus/jobs/merge` | with `"backend": "nexus-native"` and optional `native` options (`t`, `density`, `drop`, `seed`, `min_mean_cosine`, `base_model_path`, `base_model_digest`, `parent_licenses`); `"backend": "mergekit"` still refuses honestly because mergekit is a user-installed external tool |
| `POST /v1/nexus/jobs/quant-convert` | with a `native` object (`local_source_path`, `policy`, `group_size`, `min_mean_cosine`, `accept_low_fidelity`) |
| `GET /v1/nexus/jobs/:job_id` | the job record (state, progress, fixed error) |
| `GET /v1/nexus/jobs/:job_id/result` | `result.json`: the measured report, the gate verdict and, for a passed job, the validated production record |

Output lands in `<models_dir>/production-jobs/<job id>/<output_name>.safetensors` (`.nexus` for `quantize`) next to
`result.json`. Cancel removes the whole folder.

**Quality gates.**

| Op | Measured | Gate (passes when) |
|---|---|---|
| `merge` | mean cosine of the written weights to each parent over every tensor with 2 or more dimensions; count of non-finite values | the lower of the two means is at least `0.90` (a caller may only raise this) and nothing is non-finite. W3 measured 0.9990 for a good merge of base and instruct and 0.0005 for random weights. |
| `lora-merge` | cosine of the written tensor to the exact f64 `W + delta`, largest relative error, `delta / W` norm ratio | mean cosine at least `0.99999`, nothing non-finite, every adapter module merged |
| `quantize` | the compiler's per-tensor cosine and MSE, compression ratio | the registry threshold of the policy in `registry/unx-fidelity-thresholds.json` (`q8_0` 0.999, `q4_0` 0.98, `ternary-*` 0.98; `f16` is lossless / not applicable); a caller may only raise it; a hold may be accepted explicitly and is then recorded as `hold-accepted` with `user_accepted_below_threshold: true` |
| `train` | held-out loss and accuracy before and after, majority-class baseline | loss falls and accuracy beats the baseline |
| `fine-tune` | held-out loss and accuracy of the frozen base alone and with the adapter | loss falls and accuracy does not drop by more than 0.02 |

**Compatibility with the NumPy oracle.** The Rust merger is arithmetic-compatible with
`research/merge-reference/merge_reference.py` (NumPy 2 promotion rules): the output files are **byte-identical** for
all four methods in F32 and BF16 (header, order, metadata and rounding included). The DARE mask uses NumPy's
`default_rng` stream (SeedSequence and PCG64 XSL-RR, reimplemented and unit-tested against NumPy values).

## 3. How it is secure

Threat model: the operator-supplied paths, the digests and the checkpoint / dataset bytes are untrusted; the job runs
on the user's machine with their rights.

| Threat | Control | Standard |
|---|---|---|
| Path traversal, symlink and device-file tricks in input paths | absolute path, no `..`, no NUL, regular non-symlink file, required extension, size cap; re-checked when the job runs; output opened with `create_new` inside the job folder | CWE-22, CWE-59, ASVS V12 |
| A file swapped after submit, or a wrong digest on the record | the runner hashes every input and refuses a mismatch (`input-digest-mismatch`) | CWE-345, NIST SI-7 |
| Malformed or hostile safetensors | only the bounds-checked `nexus-ollama` reader is used; shapes are checked against byte lengths; unsupported dtypes and sharded inputs are refused | CWE-125, CWE-190, CWE-20 |
| A merge of unlike architectures half-applied | name sets, shapes and dtypes must match exactly, else refusal before writing; adapters with an unknown key, a missing half or a wrong shape are refused | CWE-20 |
| Fabricated quality numbers | every score is computed from the written bytes; a hold removes the output and writes no record; the older `produce_*` scaffolds stay test-only and are marked `SECURITY-WARNING` | CWE-345, UNX-QA-10, UNX-QA-12 |
| Resource exhaustion | disk cap bounds the output, a memory pre-check uses the largest tensor, a compute budget caps training, the stop callback polls cancel and the wall-time cap; one tensor is resident at a time | CWE-400, UNX-SR-24, NIST SC-5 |
| Unattended or model-initiated jobs | `confirmed: true` is required; the tool must be the pinned `nexus-native 0.1.0` bundled build | UNX-SR-24, UNX-SEC-19, NIST CM-7 |
| Leaking local paths | job errors are fixed strings; `result.json`, the record and responses carry digests and numbers only; the work order (which holds paths) is never serialised into a response | CWE-200, CWE-209, UNX-SR-11 |
| Pickle checkpoints | only `.safetensors` is read or written; resume from a checkpoint is not accepted by the native backends | CWE-502, UNX-D18 |
| Licence loss | parent licences default to `NOASSERTION`, which the record builder turns into the conservative `unknown-license` flag; pass `parent_licenses` to record real ones | UNX-LEG-01 |

The consent switch for voice and face data (D10) applies to the media production routes, not to these numeric and
weight-space ops; the child-safety rule stays locked. Records name a dataset by digest and mark it
`private_data: false`; flag personal data yourself before training on it.

## 4. How to use it

Merge two fine-tunes of one base with TIES (the management token is only needed when one is configured):

```bash
A=/models/a.safetensors; B=/models/b.safetensors; BASE=/models/base.safetensors
curl -s -X POST http://127.0.0.1:11436/v1/nexus/jobs/native -H 'content-type: application/json' -d "{
  \"job\": {\"work\": {\"op\": \"merge\", \"method\": \"ties\", \"input_paths\": [\"$A\", \"$B\", \"$BASE\"],
                     \"t\": 0.5, \"density\": 0.5}},
  \"recipe_blob_sha256\": \"$(printf recipe | sha256sum | cut -d' ' -f1)\",
  \"input_digests\": [\"$(sha256sum $A | cut -d' ' -f1)\", \"$(sha256sum $B | cut -d' ' -f1)\", \"$(sha256sum $BASE | cut -d' ' -f1)\"],
  \"output_name\": \"merged\", \"confirmed\": true}"
curl -s http://127.0.0.1:11436/v1/nexus/jobs/<job id>          # state
curl -s http://127.0.0.1:11436/v1/nexus/jobs/<job id>/result   # numbers, gate, production record
```

Other ops, same envelope (only the `work` object changes):

```json
{"op": "lora-merge", "base_path": "/models/base.safetensors", "adapter_path": "/models/adapter.safetensors", "alpha": 16}
{"op": "quantize", "source_path": "/models/m/model.safetensors", "policy": "q8_0", "min_mean_cosine": 0.9995}
{"op": "train", "dataset_path": "/data/blobs.jsonl", "hidden": 32, "epochs": 30, "lr": 0.05, "batch": 32, "seed": 1}
{"op": "fine-tune", "base_path": "/jobs/.../mlp.safetensors", "dataset_path": "/data/task2.jsonl", "rank": 4, "alpha": 8}
```

Connector training goes through the connector route with a native work order (the `backend` field is kept for the
user-installed route and is not used by the native one). The kind in `native` must equal `connector_kind`:

```json
POST /v1/nexus/jobs/connector
{"backend": "connector-peft", "connector_kind": "projector", "encoder_digest": "<sha256>",
 "language_model_digest": "<sha256>", "dataset_digest": "<sha256>", "recipe_blob_sha256": "<sha256>",
 "output_name": "conn", "confirmed": true,
 "native": {"op": "connector", "connector_kind": "projector", "encoder_path": "/models/enc.safetensors",
            "language_model_path": "/models/lm.safetensors", "dataset_path": "/data/pairs.jsonl",
            "hidden": 256, "epochs": 40, "lr": 0.05, "batch": 32, "seed": 1}}
```

The same work object also works on `POST /v1/nexus/jobs/native` (digests `[encoder, language model, dataset]`).
Limits: 50,000 rows, 2,048 input and 2,048 output dimensions, 64 MiB dataset.

Input digests go in the order the op lists them: merge `[a, b, (base)]`, lora-merge `[base, adapter]`, quantize
`[source]`, train `[dataset]`, fine-tune `[base, dataset]`. A dataset is JSONL, one `{"x": [numbers], "y": class}` per
line (at most 200,000 rows, 4,096 features, 256 classes). `quantize` needs `config.json` beside the source.

Limits and defaults: `caps` default to 4 GiB disk, 8 GiB memory, one hour; training is limited to about 3e10
multiply-adds. Hyper-parameters are range-checked and out-of-range values are refused with HTTP 422.

## 4a. Fuse (added 2026-11-29)

The Merge step of the desktop's Model Workshop (called "Fuse & merge" then) used to print a JSON recipe marked `planned` and never called the
runtime ([audit](../qa/mock-audit-2026-11-29.md) MA-05). `fuse_native.rs` and `POST /v1/nexus/jobs/fuse` make it real,
and the Workshop now submits the job (bridge action `modelsFuse`, confirmed natively), polls it (`jobGet`, `jobResult`) and
offers "Convert to .nxm" for the published model (evidence
[`2026-11-29_052545Z_workshop-real_8c2f38b`](../../HistoryTest/runs/2026-11-29_052545Z_workshop-real_8c2f38b/RUN.md)).

**How it works.** The route resolves each model (a file name in the models folder, or an absolute path to the
person's own local file), computes a content digest of every input (for a sharded model: the index plus every shard),
sizes the caps from the models, and submits a native `fuse` job. The runner re-hashes every byte, refuses unlike
architectures before writing, reads one tensor of every model at a time (dequantising GGUF blocks to `f32`), fuses it,
rounds it to the output type and measures the cosine of the written tensor to every parent. Output:

* safetensors in: one `.safetensors` with the first model's dtypes; published as a folder `<models>/<output_name>/`
  holding `model.safetensors` plus the first model's `config.json`, tokenizer and generation files (an allow-list of
  eight names), so the convert job can turn it into `.nxm`;
* GGUF in: a GGUF v3 file with the first model's metadata and tokenizer, matrices F16 and vectors F32,
  `general.file_type` = mostly-F16 and `nexus.fuse.method`; published as `<models>/<output_name>.gguf`.

Publishing uses a hard link (or a copy across volumes) and never replaces an existing name; the result then says
`published.ok: false`. The production record names every parent digest with relation `merge`.

```bash
curl -s -X POST http://127.0.0.1:11436/v1/nexus/jobs/fuse -H 'content-type: application/json' \
  -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -d '{
  "method": "linear", "models": ["llama-a.gguf", "llama-b.gguf", "llama-c.gguf"], "weights": [0.5, 0.3, 0.2],
  "output_name": "llama-fused", "confirmed": true}'
# then convert the published file to .nxm:
curl -s -X POST http://127.0.0.1:11436/v1/nexus/jobs/convert -H 'content-type: application/json' \
  -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -d '{"source": "llama-fused.gguf", "output_name": "llama-fused.nxm",
  "policy": "q8_0", "format": "nxm-v2"}'
```

| Field | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| `method` | string | required | `linear`, `slerp`, `ties`, `dare` | fuse method |
| `models` | string[] | required | 2..=8 (SLERP: 2) | file names in the models folder or absolute paths |
| `weights` | number[] | required | one per model, each 0..=1, sum 1 | weight of each model (SLERP: `t` is the second weight) |
| `base` | string | none | required for `ties`/`dare`, refused otherwise | the common base model |
| `output_name` | string | required | the job name rules | output name (no extension) |
| `publish` | bool | `true` | | place the result in the models folder |
| `density` / `drop` / `seed` | number | 0.5 / 0.3 / 0 | (0,1] / [0,1) / u64 | TIES and DARE parameters |
| `min_mean_cosine` | number | none | 0..=1 | raises the 0.90 merge gate (never lowers it) |
| `parent_licenses` | string[] | `NOASSERTION` | SPDX ids | licences recorded for the parents |
| `caps` | object | sized from the models | `ProductionCaps` bounds | explicit caps |
| `confirmed` | bool | `false` | must be `true` | explicit user action (`UNX-SR-24`) |

**Caps.** Without `caps` the route sizes them from the models instead of the generic 4 GiB disk / 8 GiB memory /
1 hour defaults, which refused ordinary 7B-class merges (MA-12): disk = output estimate (the largest model; four times
that for GGUF, whose matrices become F16) + 1 GiB, memory = largest tensor x 4 bytes x (models + 4) + 1 GiB (at least
8 GiB), wall time 24 hours. Every value stays inside the `ProductionCaps` bounds (1 TiB, 24 h), and the memory
pre-check still refuses a job that would not fit its cap.

**Security.** Model references: a bare name must resolve inside the models folder after canonicalisation (CWE-22);
an absolute path must be a regular, non-symlinked file with an allowed suffix or an Ollama GGUF blob (CWE-59).
Every shard byte is bound to the declared digest (CWE-345). Weights, counts and method combinations are range-checked
(CWE-20). The output size is computed before writing and checked against the disk cap; output files are created with
`create_new` and renamed into place (CWE-400, CWE-59). Model files are only read by the bounds-checked readers;
nothing is executed (CWE-502). NIST SP 800-53 SI-10, SI-7, AC-3.

**Limits.** Peak memory is one `f32` copy of the largest tensor per model plus three; a 600B-class fuse needs a
machine with that much RAM per tensor (not per model) and disk for an F16 output. Inputs must be the same
architecture (same tensor names and shapes); cross-architecture or cross-tokenizer fusion is not done and is refused.
GGUF types the dequantiser cannot read (`IQ1_*`, `IQ2_*`, `IQ3_*`) are refused with their type name. The quality
gate is weight-space only; perplexity and task behaviour are not measured.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `nexus-ollama` (workspace crate) | 0.1.0 | bounds-checked safetensors reader, f16/bf16 conversion, compiler | in-tree |
| `sha2`, `serde_json`, `tokio` (already in the lock file) | as locked | digests, JSON, blocking worker | no new crate was added; no live advisory lookup was run for this change (no new dependency to look up) |
| NumPy (test oracle only, not shipped) | 2.5.3 | byte-parity reference | not shipped; no lookup |

## 6. Limitations and known risks

- Merge methods: four of the twelve in the vocabulary; the rest refuse. Merges are weight-space only: perplexity and
  task behaviour are not measured (`not_measured` says so in every record); the cosine gate catches broken merges, not
  poor ones.
- Memory: a tensor is decoded to `f32` whole, so peak memory is about ten copies of the largest tensor.
- Training is single-threaded `f32`. Output is byte-identical on the same build and platform; `exp` comes from the
  platform's libm, so bytes may differ across platforms.
- `train` / `fine-tune` do not resume from a checkpoint; a job with `resume_from` is not run by the native tool.
- The quantiser is the existing `nexus-ollama` compiler, so its limits apply (the architectures it knows; a missing
  `config.json` is refused). Post-training ternary of SmolLM2 is held by the gate (mean cosine 0.879); it needs QAT.
- A symlinked parent directory of an input is not detected (the file itself must not be a symlink).
- Connector training learns from precomputed feature/target pairs; it does not extract features with the encoder or
  score the connected model end to end (`not_measured` says so). The `produce_connector` function in
  `connector_training.rs` remains a labelled test scaffold and is not reachable from any route.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `the native job was refused: native-input-refused` (422) | a path is relative, has `..`, is a symlink, has the wrong extension, does not exist, or is over the size cap |
| `native-input-digest-count-mismatch` | the digest list does not match the op's input list (see the order above) |
| job failed `input-digest-mismatch` | the file changed or the digest was computed for another file |
| job failed `tensor name sets differ: refusing to merge unlike architectures` | the checkpoints are not the same architecture |
| job failed with `... mean cosine similarity of 0.7183, below the 0.9000 threshold` | the gate held the merge or quantisation; read `result.json` for the numbers, choose related parents, or for `quantize` pass `accept_low_fidelity: true` to accept and record it |
| job failed `a config.json next to the source is required` | put the model's `config.json` beside the `.safetensors` file |
| job failed `training diverged` | lower `lr`; gradients are clipped at norm 5 but a very large `lr` still diverges |
| job failed `the training budget exceeds the compute cap` | reduce epochs, hidden size or rows |
| `memory-cap-exceeded` | raise `caps.memory_mb` or merge smaller checkpoints |

## 8. Test evidence

- [`HistoryTest/runs/2026-11-28_153706Z_native-backends_3d44f22`](../../HistoryTest/runs/2026-11-28_153706Z_native-backends_3d44f22/RUN.md):
  14 passed, 0 failed, 0 skipped. Highlights (from `logs/output.log`): all 12 synthetic merges (F32 and BF16 x linear,
  slerp, two TIES, two DARE) byte-identical to the NumPy oracle; all 4 methods on real SmolLM2-135M +
  SmolLM2-135M-Instruct byte-identical to the oracle (mean cosine to the parents 0.9991 linear, 0.9966 / 0.9998 TIES);
  quantisation read-back of the written file matches W3's earlier numbers (f16 1.000000, q8_0 0.999984, q4_0 0.996017,
  ternary-hybrid 0.879274, held by the gate); unrelated random models fail the merge gate (cosine 0.718); LoRA merge
  equals the exact f64 result (F32 5.9e-8 max error); train, fine-tune and LoRA merge chain end to end.
- Unit tests: `merge_native` (PCG64 equals NumPy values), `lora_native`, `train_native`, `native_work`.
- [`HistoryTest/runs/2026-11-28_162114Z_native-backends_f1cd8bb`](../../HistoryTest/runs/2026-11-28_162114Z_native-backends_f1cd8bb/RUN.md): connector training, 19 passed (4 unit, 15
  integration): projector and adapter reach held-out cosine 0.995 and 0.99998 against a 0.02 constant baseline,
  unrelated targets are held and removed, a caller floor of 1.0 fails the job, output is deterministic, hostile
  datasets, wrong digests, non-safetensors parents and a mismatched kind are refused.
- [`HistoryTest/runs/2026-11-28_162011Z_e2e_f1cd8bb`](../../HistoryTest/runs/2026-11-28_162011Z_e2e_f1cd8bb/RUN.md):
  the opaque-box E2E suite, 234 of 234. Its earlier run
  ([`2026-11-28_161847Z_e2e_f1cd8bb`](../../HistoryTest/runs/2026-11-28_161847Z_e2e_f1cd8bb/RUN.md), 220 of 234)
  found two source headers without a standards citation, a Windows-path literal and missing Python dependencies;
  all were fixed.
- [`HistoryTest/runs/2026-11-28_162052Z_security-scan_f1cd8bb`](../../HistoryTest/runs/2026-11-28_162052Z_security-scan_f1cd8bb/RUN.md):
  `cargo audit` (RustSec, 1571 advisories, 377 crates): 0 vulnerabilities, 1 warning (`paste` 1.0.15 unmaintained,
  RUSTSEC-2024-0436, transitive, no fix available).
- [`HistoryTest/runs/2026-11-29_050711Z_fuse_02de684`](../../HistoryTest/runs/2026-11-29_050711Z_fuse_02de684/RUN.md):
  fuse route tests 4/4 (three-way linear value for value, two-way equal to the `merge` kernels for slerp/ties/dare,
  mixed Q4_0/Q8_0/F16/F32 GGUF plus an Ollama blob fused and converted to `.nxm`, refusals), `native_backends` 18/18,
  runtime unit tests 624 passed, nexus-ollama 49 passed.
- [`HistoryTest/runs/2026-11-29_050828Z_fuse-real_02de684`](../../HistoryTest/runs/2026-11-29_050828Z_fuse-real_02de684/RUN.md):
  real SmolLM2-135M models, 22/22 checks. Instruct Q8_0 + Q4_K_M GGUF fused (cosine 0.99975 to each parent),
  converted to `.nxm` and asked "What is the capital of France?": "The capital of France is Paris." Instruct + base
  safetensors fused with linear and SLERP, published with their sidecars, converted and chatted ("The capital of
  France is Paris. It is a city located in the northern part of the country...").
