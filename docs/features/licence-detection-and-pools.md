# Licence detection across formats, licence inheritance and runtime licence pools (D31, LIC plan)

Owner request (2026-12-05, thread "Add license-aware routing and detection"): users pick the licences they
accept with checkboxes, optionally auto-detected from their project; P2P-AI routes requests only to nodes and
models whose licences fit; NEXUS detects the licence of every model format including `.nxm`, and the merge /
grow format tracks which parts carry which licence so routing can target **licence pools** at run time.

This page is both the plan (section 9, `LIC-*` ids, shared with P2P-AI) and the feature page for what NEXUS
built. P2P-AI's side is `P2P-AI/docs/features/licence-routing.md`; its design is
`P2P-AI/docs/brainstorm/12-license-selection-and-routing.md` §2.5 (D31). Roadmap row: "Next priorities #7" in
[`../ROADMAP_STATUS.md`](../ROADMAP_STATUS.md).

> NEXUS states what files declare. It does not give legal advice and does not decide which branch of an SPDX
> `OR` a user may pick.

## 1. Overview

| Piece | What it does | Where |
|---|---|---|
| Format-wide detection (LIC-1) | One licence id from `registry/unx-license-flags.json` (17 ids) or `unknown`, from every evidence NEXUS can read | `crates/nexus-detect/src/licence_detect.rs` |
| Project detection (LIC-2) | The licence of a user's software project (LICENSE, package.json, Cargo.toml, pyproject.toml) | same module, `detect_project_licence` |
| Grow inheritance (LIC-3) | A grown `.nxm` component carries the licences of **every** source model | `crates/nexus-runtime/src/grow_nxm.rs` |
| Merge / train inheritance (LIC-5) | Produced-model records fill missing parent licences by detection | `crates/nexus-runtime/src/native_work.rs` |
| Runtime licence pools (LIC-4) | Which components of a composite a licence set lets the runtime load | `crates/nexus-ollama/src/licence_pool.rs`, `POST /v1/nexus/composites/licence-pool`, `nexus-runtime licence-pool` |
| Runtime licence manifest (D31, earlier) | Per-component manifest the gateway evaluates | `runtime_license_manifest` in `composite_v21.rs`, verify route |

## 2. How it works

```mermaid
flowchart LR
  A[GGUF header] --> R
  B[safetensors __metadata__] --> R
  C[ONNX metadata_props] --> R
  D[README.md front matter] --> R
  E[LICENSE / COPYING text] --> R
  F[Ollama licence layer] --> R
  G[.nxm component record] --> R
  R{resolve_evidence} -->|one id or unknown| X[LicenceDetection]
  X --> GR[grow / merge: SPDX AND of all parts]
  GR --> NXM[.nxm component licence record]
  NXM --> M[runtime licence manifest]
  NXM --> P[licence pool selection]
  M --> GW[P2P-AI gateway D31 gate]
  P --> GW
```

### 2.1 Evidence and precedence

Strongest first: `.nxm` component record → weight header (GGUF `general.license`, safetensors
`modelspec.license`, ONNX `license`/`licence`/`license_name`) → model card (`license:` in README front matter) →
Ollama licence layer → licence text file → package manifest (projects only).

Every declared string goes through the registry and the SPDX aggregator (`resolve_declared`): a single id or
SPDX id maps directly; `other`, empty, an unknown id, an unparsable or over-long string, or an expression of
several licences (`MIT OR Apache-2.0`) gives `unknown` here — the whole expression is kept as evidence and the
P2P-AI resolver evaluates it part by part.

Licence texts are identified by stable phrases (`identify_licence_text`, 16 fingerprints, one per registry
licence). AGPL/LGPL are checked before GPL, the NC/SA Creative Commons variants before plain CC-BY. GPL v2 and any
licence outside the registry are not guessed. A file with two unrelated licence texts is `unknown`.

### 2.2 The resolution rule (`resolve_evidence`)

1. Evidence that resolved to `unknown` decides nothing but is kept for the audit trail.
2. All resolved evidence agrees → that id; `decided_by` is the strongest source that named it.
3. Sources disagree → `unknown` with `conflict: true` (P2P-AI: `licence_conflict`).
4. Exception: a `.nxm` component record is authoritative for a NEXUS file; a disagreeing weaker source is noted.

Real check (2026-12-05, model cards fetched from Hugging Face): SmolLM2-135M, Qwen2.5-0.5B-Instruct (card +
LICENSE agree), TinyLlama → `apache-2.0`; phi-2 (card + LICENSE), gpt2 → `mit`; musicgen-small →
`cc-by-nc-4.0`; sd-turbo (Stability AI licence, not in the registry, no card field) → `unknown`; FLUX.1-schnell
(gated, nothing readable) → `unknown`.

### 2.3 Inheritance in grow and merge

`grown_licence(plan)` reads every source of a grow plan **before** its `nxm:` sources are resolved, so a source
that is a `.nxm` component uses that component's licence record. Other sources are detected (header + folder).
Distinct licences are joined with SPDX `AND`; flags are the union, except that `permissive` and
`commercial-allowed` survive only when every part has them; any unknown part makes the whole record
`NOASSERTION` + `unknown-license`. The grow report JSON now has a `licence` object (`spdx`, `flags`, and the
per-source evidence), and the grown component's licence record is written into the `.nxm`.

Merge / fine-tune / quantise production records (`native_work.rs`): a licence the caller declared in
`parent_licenses` wins; a missing one is detected from the input file and its folder; anything unresolved stays
`NOASSERTION`.

### 2.4 Runtime licence pools

`select_licence_pool(identity, policy)` evaluates every component of an opened composite:

| Component outcome | Meaning |
|---|---|
| `routed` | Every licence id in its declaration is accepted (and, for `train`, it has no use restrictions) |
| `licence_unknown` | No record, `NOASSERTION`, or an id outside the registry (allowed only with `allow_unknown`) |
| `licence_denied` | A licence id in the declaration is not accepted |
| `use_denied` | The run names `train` and the component's terms restrict use (RAIL, Llama, Gemma, FLUX-dev) |

| Selection outcome | Meaning |
|---|---|
| `routed` | Every component fits |
| `routed_partial` | Optional components were left out; `allowed` lists what may load |
| `licence_pool_denied` | A **required** component does not fit, or nothing fits: nothing loads |
| `invalid_policy` | The policy was refused (unknown use, non-registry id, too many entries) |

This is what lets one composite built from parts under different licences serve different people: an
Apache-only request gets the Apache backbone without the CC-BY-NC expert; a request that accepts both gets both.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Licence laundering (an NC/unknown part merged into a permissive-looking container) | SPDX `AND` of every part, `unknown` poisons the whole, required component failure denies the pool | CWE-863, NIST AC-3, UNX-SR-22 |
| Guessing a licence from weak or hostile metadata | Registry-only ids, fail-closed `unknown`, conflicts refused | CWE-20, CWE-116, NIST CM-7 |
| Path tricks while reading licence files | Fixed file names only; `symlink_metadata` refuses links; handle re-checked after open | CWE-22, CWE-59, CWE-367 |
| Resource exhaustion | 256 KiB per text file, 32 evidence items, 512-byte expressions, 256 components, 64 policy entries | CWE-400, CWE-770 |
| Code execution from model files | Pickle checkpoints never opened; headers only through the bounded readers | UNX-SR-01, CWE-502 |
| Leaking local paths or content | File names only in evidence; licence texts never copied into reports; pool answers carry ids and fixed codes | CWE-200, CWE-532 |
| Widening through the API | Strict JSON (`deny_unknown_fields`), policy can only remove components; refusals recorded as security events | NIST AC-6, AU-2 |

Formal compliance requires assessment; these controls follow the cited standards but do not certify anything.

## 4. How to use it

```bash
# A model folder, file or composite
nexus-runtime licence-detect /models/qwen2.5-0.5b
nexus-runtime licence-detect /models/my.nxm
# A software project (used by P2P-AI to pre-tick the accepted licences)
nexus-runtime licence-detect --project ~/src/my-app
# Which components may load for an Apache/MIT-only commercial run
nexus-runtime licence-pool /models/my.nxm --accept apache-2.0,mit
# Over HTTP (models folder on the runtime)
curl -s -X POST http://127.0.0.1:PORT/v1/nexus/composites/licence-pool \
  -H 'content-type: application/json' \
  -d '{"container_name":"my.nxm","policy":{"accepted":["apache-2.0"],"uses":["train"]}}'
```

Commands: [`../commands/licence-detect.md`](../commands/licence-detect.md),
[`../commands/licence-pool.md`](../commands/licence-pool.md). Grow output: [`../commands/grow.md`](../commands/grow.md).

## 5. Dependencies

No new crate. Uses `serde`, `serde_json` (workspace pins) and the existing bounded readers in `nexus-detect`.
CVE status: no dependency added or changed, so no new SCA finding is possible from this change; the workspace's
standing `cargo audit` results apply (see [`../SECURITY-LOG.md`](../SECURITY-LOG.md)).

## 6. Limitations and known risks

- Only the 17 registry licences resolve. Stability AI, Qwen research, Llama 3/3.1/3.3, DeepSeek, Mistral research
  and other model-specific terms read as `unknown` until a registry entry (and fingerprint) is added.
- A dual-licence expression (`MIT OR Apache-2.0`) is not one id at this layer; the pool rule needs **every** id
  in it accepted, which is stricter than choosing a branch.
- DDUF archives are not opened for a README/LICENSE inside; their licence comes from the folder around them.
- `.nxm` licence records are as good as the evidence used when the component was added; the composite signature
  (UNX-SEC) protects them from later edits, not from a wrong first declaration.
- The runtime server does not yet refuse to *load* an excluded component on its own (LIC-6): the selection is
  advisory to the caller and enforced by the P2P-AI gateway.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `"id": "unknown", "conflict": true` | Two sources name different licences | Fix the model card or LICENSE; the notes list both |
| `unknown` for a well-known model | Its licence is not one of the 17 registry ids | Add a registry entry + fingerprint (both repos, CI sync-check) |
| Grow output says `NOASSERTION` | A source had no readable licence | Put the licence in the source folder's README front matter, or use an `.nxm` source with a record |
| `invalid_policy` | An accepted entry is not one registry id, or an unknown use | Use ids such as `apache-2.0`; uses are `train`, `redistribute`, `copy-outputs` |
| Exit code 3 from `licence-pool` | `licence_pool_denied` or `invalid_policy` | Read `reason` and the per-unit outcomes |

## 8. Test evidence

Runs archived 2026-12-05 against commit `2d2aace` (all `pass`):

| Run | What |
|---|---|
| `HistoryTest/runs/2026-12-05_143152Z_licence_2d2aace` | nexus-detect lib tests, 165 passed (15 licence_detect) |
| `HistoryTest/runs/2026-12-05_143200Z_licence_2d2aace` | nexus-ollama lib tests, 86 passed (7 licence_pool) |
| `HistoryTest/runs/2026-12-05_143201Z_licence_2d2aace` | nexus-runtime grow_nxm + native_work lib tests, 9 passed (6 licence inheritance) |
| `HistoryTest/runs/2026-12-05_143220Z_licence_2d2aace` | grow_native integration tests, 9 passed |
| `HistoryTest/runs/2026-12-05_143251Z_licence_2d2aace` | licence-detect on 8 real Hugging Face model cards (results in section 2.2) |

## 9. Plan and task ids (shared with P2P-AI)

| Id | Task | Repo | Status (2026-12-05) |
|---|---|---|---|
| LIC-1 | Licence detection across formats (GGUF, safetensors, ONNX, model card, licence files, Ollama layer, `.nxm`) | nexus-engine | Done |
| LIC-2 | Project licence detection | nexus-engine | Done |
| LIC-3 | Grown `.nxm` components inherit every source's licence | nexus-engine | Done |
| LIC-4 | Runtime licence pools: selection, HTTP route, CLI | nexus-engine | Done |
| LIC-5 | Merge/train/quantise records detect missing parent licences | nexus-engine | Done |
| LIC-6 | Runtime loader refuses excluded components on its own (opt-in `NEXUS_LICENCE_ACCEPTED`) | nexus-engine | Planned |
| LIC-7 | Nodes advertise a digest-bound licence record + NEXUS runtime manifest; gateway uses it only as `weight-metadata`/`nexus-component` evidence when signed, otherwise advisory | P2P-AI + nexus-engine | Planned (design in P2P-AI licence-routing.md) |
| LIC-8 | Project auto-detect pre-ticks the checkboxes: CLI `--licence-from-project`, desktop + web panels | P2P-AI | Done |
| LIC-9 | Per-project licence block stored on the project and sent with every run (web) | P2P-AI | Done |
| LIC-10 | Gateway routes `routed_partial` requests to the licence pool a NEXUS node reports (sends the allowed component list) | P2P-AI + nexus-engine | Planned |
| LIC-11 | More registry licences (Llama 3.x, Qwen, Stability, DeepSeek, Mistral) with fingerprints in all four tables | both | Planned |
