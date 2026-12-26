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
| Format-wide detection (LIC-1) | One licence id from `registry/unx-license-flags.json` (28 licences) or `unknown`, from every evidence NEXUS can read | `crates/nexus-detect/src/licence_detect.rs` |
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
Ollama licence layer → licence text file → package manifest (projects only) → fetch record. The fetch record
(`.verified.json`, written by `scripts/real/fetch_models.py` beside the files it checked) is the weakest source: it only
counts when nothing else in the folder speaks, and one that disagrees gives `unknown` (`LTX-E34`, 2026-12-26).

Every declared string goes through the registry and the SPDX aggregator (`resolve_declared`): a single id or
SPDX id maps directly; `other`, empty, an unknown id, an unparsable or over-long string, or an expression of
several licences (`MIT OR Apache-2.0`) gives `unknown` here — the whole expression is kept as evidence and the
P2P-AI resolver evaluates it part by part.

Licence texts are identified by stable phrases (`identify_licence_text`; every registry licence has a
fingerprint, and a unit test fails when one is missing). AGPL/LGPL are checked before GPL, the NC/SA Creative Commons variants before plain CC-BY. GPL v2 and any
licence outside the registry are not guessed. A file with two unrelated licence texts is `unknown`.

**A plain licence with limits of its own is not the plain licence** (`LTX-E26`, 2026-12-26). "Community" and "modified"
licences quote MIT or Apache and add a revenue limit, a user limit or forbidden uses. A text with such a phrase
(`LIMIT_PHRASES`) is never read as `mit`, `apache-2.0`, `bsd-3-clause`, `cc0-1.0`, `cc-by-4.0` or `cc-by-sa-4.0`; without an entry of
its own it is `unknown`. Before, the LTX-2.x licence was read as Apache-2.0 and the modified MIT licence of Kimi K2 as MIT.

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

### 2.5 Loader licence gate (LIC-6, opt-in)

`crates/nexus-runtime/src/licence_gate.rs`. When the operator sets `NEXUS_LICENCE_ACCEPTED` (comma-separated
registry ids), `serve` checks each model that a request wants an answer from **before any weight is read** and refuses
one whose licence is not in the set (HTTP 400, `security_error`, a `licence-gate-refused` security event).
`nexus-runtime run` checks its model the same way and ends with an error, and `nexus-runtime decide --next-models-dir`
leaves such models out of its search. Without the variable nothing changes.

**Nothing else asks this rule.** Every other command, such as `bench`, `guard`, `sweep` or `train-lora`, opens the model
it is told to open, and so does `decide` for the models that you name. The same is true inside the server for training
and distillation jobs, model growth, and the model parts that the swarm runs.

| Model | How its licence is decided |
|---|---|
| `.nxm` v2.1 composite | Component records through the licence pool (2.4): `routed` and `routed_partial` load, `licence_pool_denied` refuses |
| `.nexus`, compiled `.nxm`, GGUF, safetensors, ONNX, LM Studio | `detect_model_licence` (weight header, model card, LICENSE next to it) |
| Ollama (direct load) | Its licence layer (`application/vnd.ollama.image.license`) through the same fingerprints |
| Media models since 2026-12-26 (`LTX-E34`): picture, clip, music, speech, transcription, vision, text recognition, evidence check, LoRA adapters, the tiny preview decoder | `detect_model_licence` of the folder or file. A part with a licence of its own is required too: Sana needs `apache-2.0` **and** `gemma` |

A refused media model answers HTTP 403 with `licence-gate-refused:<outcome>:<licence ids>`. An adapter's own licence is
checked apart from the base model's. **Not covered, on purpose:** the safety models of the content gate, because refusing
one of them would weaken a safety check. Also not covered: programs outside the runtime that a person set up as a worker
(for example Piper); the runtime does not load their models.

`unknown` and conflicting licences are refused unless `NEXUS_LICENCE_ALLOW_UNKNOWN=1`. A list that names a
non-registry id (or `unknown`) refuses **every** load (`invalid_policy`) instead of silently widening. The
variables are read once, at the first load.

### 2.6 Licence report in `/api/show` (LIC-7)

`POST /api/show` now carries `nexus_licence`: `{id, source, conflict, notice, components}` (registry ids and evidence
class only; for a composite `id` is `composite` and `components` lists `{component, licence, scope}`). A P2P-AI
node passes it on as `licence_hint` and the gateway shows it as `licence_advisory` with `routes: false`; the
gateway's catalogue stays the routing authority.

### 2.7 Registry licences added 2026-12-05 (LIC-11)

Flags follow each published text, checked 2026-12-05. A licence that allows commercial use only under a
user-count or revenue threshold is **not** marked `commercial-allowed` (same rule as `llama3.2`).

| Id | SPDX | Flags | Fingerprint phrase | Hugging Face card |
|---|---|---|---|---|
| `llama3.1` | `LicenseRef-Llama-3.1-Community` | use-restrictions, attribution | "llama 3.1 community license" | `license: llama3.1` |
| `llama3.3` | `LicenseRef-Llama-3.3-Community` | use-restrictions, attribution | "llama 3.3 community license" | `license: llama3.3` |
| `llama4` | `LicenseRef-Llama-4-Community` | use-restrictions, attribution | "llama 4 community license" | `license: llama4` |
| `qwen` | `LicenseRef-Qwen-License` | use-restrictions, attribution | "qwen license agreement" | `license: other` + `license_name: qwen` |
| `qwen-research` | `LicenseRef-Qwen-Research-License` | non-commercial, use-restrictions, attribution | "qwen research license agreement" | `license_name: qwen-research` |
| `stabilityai-ai-community` | `LicenseRef-Stability-AI-Community` | use-restrictions, attribution | "stability ai community license agreement" | `license_name: stabilityai-ai-community` |
| `deepseek` | `LicenseRef-DeepSeek-License` | commercial-allowed, use-restrictions, rail, attribution | "deepseek license agreement" | `license_name: deepseek` |
| `mrl` | `LicenseRef-Mistral-Research-License` | non-commercial, use-restrictions | "mistral ai research license" | `license_name: mrl` |

Cards that say `license: other` are now read through `license_name`; an unrecognised name stays `unknown`.

**Added 2026-12-26 (`LTX-E26`), texts read the same day in the `Lightricks/LTX-2` repository:**

| Id | SPDX | Flags | Fingerprint phrase | Hugging Face card |
|---|---|---|---|---|
| `ltx-2-community` | `LicenseRef-LTX-2-Community` | use-restrictions, rail, attribution, share-alike, host-is-distribution, distill-derivative | "ltx-2 community license agreement" | `license_name: ltx-2-community-license-agreement` |
| `ltx-2x-community` | `LicenseRef-LTX-2.x-Community` | use-restrictions, rail, attribution, share-alike, host-is-distribution, distill-derivative | "ltx-2.x community license agreement" | `license_name: ltx-2.x-community-license-agreement` |

Two new optional keys of a registry entry came with them. `aliases` are other names for the same licence on model cards; an
alias that already means another licence stops the program at start. `notice` is one sentence about a limit that the flags do
not show, a revenue or user threshold. Eight entries have one: four Llama licences, Qwen, Stability AI and both LTX licences. It is shown in NEXUS Desktop when the licence is ticked and before a download, in `/api/show` and in the
reason of a refusal, so nobody accepts such a licence without having seen the limit.

### 2.8 Licence pools over the network (LIC-10b)

A P2P-AI gateway with `GATEWAY_LICENCE_POOLS=true` may run a composite without some of its optional parts when the
caller's accepted licences leave them out. The list travels gateway → node → nexus-proxy → nexus-runtime:

```mermaid
flowchart LR
  G[Gateway: licence_pool.exclude] -->|only nodes listing licence_pool_v1| N[Node]
  N -->|nexus_licence_pool, forced engine only| P[nexus-proxy]
  P -->|runtime-served models only; Ollama: 400| R[nexus-runtime]
  R -->|ids must be optional composite components| L[load + run]
```

- **Shape** (one parser for both services, `nexus_p2p_profile::parse_licence_pool`):
  `"nexus_licence_pool": {"exclude": ["nc-expert", ...]}`, 1..=64 ids, each 1..=128 characters from
  `A-Z a-z 0-9 . _ : / @ + -`, no other key. Anything else: HTTP 400 `invalid_request_error`.
- **nexus-proxy** (`routes/chat.rs`, `check_licence_pool`): checks the shape on `/api/chat`, `/api/generate` and
  `/v1/chat/completions`, forwards the field to the runtime, and refuses it (400) for a model served by Ollama,
  which cannot leave parts out.
- **nexus-runtime** (`server.rs` `licence_pool_check`, `licence_gate::check_pool_exclude`): before the model loads,
  the ids must all be optional components of the `.nxm` v2.1 composite being run; a required component, an unknown
  id or a model that is not a composite gives 400 `security_error` and the security event `licence-pool-refused`.
- **Handshakes**: both services list `licence_pool_v1` in `GET /nexus/p2p/profile`. A P2P-AI node lists it to its
  gateway only while its engine is a forced `nexus-proxy` (no Ollama fallback) whose handshake lists it, and
  re-checks that just before it sends the run.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Licence laundering (an NC/unknown part merged into a permissive-looking container) | SPDX `AND` of every part, `unknown` poisons the whole, required component failure denies the pool | CWE-863, NIST AC-3, UNX-SR-22 |
| A licence that adds limits passes as MIT or Apache | A text with a limit phrase is never a plain licence; revenue and user limits are shown before accepting | CWE-863 |
| A picture, sound or helper model gets around the accepted list | The media loaders ask the same gate before any weight is read; refusals are security events | CWE-863, NIST AC-3, AU-2 |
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

- Only the 25 registry licences resolve. They include the Llama 3.1, 3.2, 3.3 and 4, Gemma, Qwen, Qwen research,
  DeepSeek, Stability AI community and Mistral research terms. Any other model-specific text reads as `unknown` until a
  registry entry (and fingerprint) is added.
- A dual-licence expression (`MIT OR Apache-2.0`) is not one id at this layer; the pool rule needs **every** id
  in it accepted, which is stricter than choosing a branch.
- DDUF archives are not opened for a README/LICENSE inside; their licence comes from the folder around them.
- `.nxm` licence records are as good as the evidence used when the component was added; the composite signature
  (UNX-SEC) protects them from later edits, not from a wrong first declaration.
- The loader gate (LIC-6) is off unless `NEXUS_LICENCE_ACCEPTED` is set, and only `serve`, `run` and the search of
  `decide` ask it (section 2.5). Chat loads only a composite's compiled
  text weights, never its optional components, so `routed_partial` cannot load an excluded part today; a future
  loader that runs optional components must take the pool's `allowed` list.
- A model with no card or LICENSE next to it is `unknown` to the gate; native `.nexus` files carry no licence
  field yet, so they need a card in their folder (or `NEXUS_LICENCE_ALLOW_UNKNOWN=1`).
- Licence pools across the network (LIC-10 / LIC-10b): the runtime accepts a pool only for a `.nxm` v2.1 composite
  whose excluded ids are all OPTIONAL components (§2.8). Chat still runs only a composite's compiled text weights, so
  a composite without them cannot serve chat with or without a pool; a direct GGUF / safetensors / Ollama model
  always refuses a pool. The live test used a GGUF (refusal path); the accept path is covered by a unit test on a
  real composite file. nexus-proxy lists `licence_pool_v1` on the assumption that its runtime is the same release; an older runtime
  behind a newer proxy would ignore the field (mitigation: upgrade both together, as the release ships them).

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `"id": "unknown", "conflict": true` | Two sources name different licences | Fix the model card or LICENSE; the notes list both |
| `unknown` for a well-known model | Its licence is not one of the 25 registry ids | Add a registry entry + fingerprint (both repos, CI sync-check) |
| Grow output says `NOASSERTION` | A source had no readable licence | Put the licence in the source folder's README front matter, or use an `.nxm` source with a record |
| `invalid_policy` | An accepted entry is not one registry id, or an unknown use | Use ids such as `apache-2.0`; uses are `train`, `redistribute`, `copy-outputs` |
| Exit code 3 from `licence-pool` | `licence_pool_denied` or `invalid_policy` | Read `reason` and the per-unit outcomes |
| `licence gate (licence_unknown)` on every model | `NEXUS_LICENCE_ACCEPTED` set, models have no card | Add a README with `license:` next to the model, or `NEXUS_LICENCE_ALLOW_UNKNOWN=1` |
| `licence gate (invalid_policy)` | The list names a non-registry id or `unknown` | Use registry ids only (section 2.7 and the registry file) |

## 8. Test evidence

Runs archived 2026-12-05 against commit `2d2aace` (all `pass`):

| Run | What |
|---|---|
| `HistoryTest/runs/2026-12-05_143152Z_licence_2d2aace` | nexus-detect lib tests, 165 passed (15 licence_detect) |
| `HistoryTest/runs/2026-12-05_143200Z_licence_2d2aace` | nexus-ollama lib tests, 86 passed (7 licence_pool) |
| `HistoryTest/runs/2026-12-05_143201Z_licence_2d2aace` | nexus-runtime grow_nxm + native_work lib tests, 9 passed (6 licence inheritance) |
| `HistoryTest/runs/2026-12-05_143220Z_licence_2d2aace` | grow_native integration tests, 9 passed |
| `HistoryTest/runs/2026-12-05_143251Z_licence_2d2aace` | licence-detect on 8 real Hugging Face model cards (results in section 2.2) |

Runs archived 2026-12-05 against commit `a6f8a7c` (LIC-6, LIC-7, LIC-11):

| Run | What | Verdict |
|---|---|---|
| `HistoryTest/runs/2026-12-05_201243Z_licence_a6f8a7c` | nexus-detect lib tests, 167 passed (2 new LIC-11 tests) | pass |
| `HistoryTest/runs/2026-12-05_201307Z_licence_a6f8a7c` | nexus-runtime lib tests: 908 passed, 1 failed (a safeguard-count test broken by another thread's DRV-7 commit, see its note), all 6 licence_gate tests pass | fail (not caused by this change) |
| `HistoryTest/runs/2026-12-05_201643Z_licence_a6f8a7c` | 8 published licence texts + 3 real `license_name` cards: 11/11 detected correctly | pass |
| `HistoryTest/runs/2026-12-05_201648Z_licence_a6f8a7c` | Live loader gate on a real GGUF: 7/7 scenarios as expected (off, unknown refused/allowed, MIT loads, Qwen Research denied/accepted, invalid list) | pass |
| `HistoryTest/runs/2026-12-05_201659Z_licence_a6f8a7c` | Registry Python tests 3/3 | pass |

## 9. Plan and task ids (shared with P2P-AI)

| Id | Task | Repo | Status (2026-12-05) |
|---|---|---|---|
| LIC-1 | Licence detection across formats (GGUF, safetensors, ONNX, model card, licence files, Ollama layer, `.nxm`) | nexus-engine | Done |
| LIC-2 | Project licence detection | nexus-engine | Done |
| LIC-3 | Grown `.nxm` components inherit every source's licence | nexus-engine | Done |
| LIC-4 | Runtime licence pools: selection, HTTP route, CLI | nexus-engine | Done |
| LIC-5 | Merge/train/quantise records detect missing parent licences | nexus-engine | Done |
| LIC-6 | Runtime loader refuses models outside the accepted set on its own (opt-in `NEXUS_LICENCE_ACCEPTED`, section 2.5) | nexus-engine | Done |
| LIC-7 | NEXUS `/api/show` reports `nexus_licence`; node passes it as `licence_hint`; gateway shows it as advisory (section 2.6) | P2P-AI + nexus-engine | Done (advisory) |
| LIC-7b | Gateway may use a node's licence report for routing when the operator trusts that node for attestations and it is bound to the catalogue digest | P2P-AI | Planned |
| LIC-8 | Project auto-detect pre-ticks the checkboxes: CLI `--licence-from-project`, desktop + web panels | P2P-AI | Done |
| LIC-9 | Per-project licence block stored on the project and sent with every run (web) | P2P-AI | Done |
| LIC-10 | Gateway licence pools: optional manifest units left out (`GATEWAY_LICENCE_POOLS`, nodes with `licence_pool_v1` only), exclusion sent in the node body | P2P-AI | Done (gateway; nodes refuse pool jobs until LIC-10b) |
| LIC-10b | Node, nexus-proxy and runtime pass and honour `licence_pool.exclude`; node then lists `licence_pool_v1` | P2P-AI + nexus-engine | Done 2026-12-06 (§2.8) |
| LIC-11 | 8 more registry licences (section 2.7) with fingerprints in all four tables, `license_name` on cards | both | Done |
