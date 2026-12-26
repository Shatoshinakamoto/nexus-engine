# Fourth mode: base rows of Domains II, IV and V connected to the running runtime (2026-12-26)

Built by the thread "Connect fourth-mode conversion and training features", after the reach audit of the same day
(`audit-2026-12-26-fourth-mode-reach.md` in the project files). The audit found that most ticked rows are used only by
tests. This page lists the rows that a person can now use through a route, and says which rows were left alone.

No tick and no total was changed: the owner has not yet said how these rows are to be counted.
The test file `crates/nexus-runtime/tests/fourth_mode_live_connect.rs` is not in `TEST_FILES` of
`scripts/fourth_mode_cap_evidence.py` for that reason.

## 1. Overview

A row counts as connected when a person can reach the feature through a route, a page or a command, and a test goes
through that same way. The engine pieces already existed and were correct; they were not called by anything except tests.

| Domain | Row | What a person can now do | Where |
|---|---|---|---|
| II | CAP-051 | Every finding given to `POST /v1/nexus/sweeps/step` is written to a SQLite ledger and read back with its Merkle root | `POST /v1/nexus/sweeps/{id}/findings` |
| II | CAP-052 | Ask the same call to consolidate: duplicates merge, disagreeing verdicts are listed as contradictions, no row is deleted | `findings` with `{"consolidate": true}` |
| II | CAP-041 | The sweep cursor is saved to SQLite on every step and brought back after a restart | `POST /v1/nexus/sweeps/{id}/restore` |
| II | CAP-045 | An atomic checkpoint file with an integrity tag is written on every step | `<models folder>/.sweeps/<id>.nxckpt` |
| II | CAP-062 | `stop_when_saturated: N` pauses a sweep after N steps without a new distinct finding; `/resume` continues | `POST /v1/nexus/sweeps/step` |
| II | CAP-068 | Compare two sweeps: new issues, resolved, persisting | `POST /v1/nexus/sweeps/{id}/drift` |
| II | CAP-074 | Save and list named `M x #B` presets | `GET` and `POST /v1/nexus/sweeps/presets` |
| IV | CAP-127 | `curriculum_near_dup` drops exact and near duplicate rows and trains easy rows first | `POST /v1/nexus/growth/consolidate` |
| IV | CAP-140 | `accepted_licences` keeps rows with another SPDX licence out of the cell and names them | same |
| IV | CAP-126 | `contrastive_pairs` returns the DPO pairs (verified answer against failed attempt) of the rows used | same |
| V | CAP-198 | `scrub_pii` removes e-mail addresses, phone numbers, IPv4 addresses, SSN-shaped numbers and secrets from the training text | same |
| V | CAP-195 | A conversion ends with a signed statement (source digest, recipe, output digest); a second route checks it against the file | `convert/stream`, `POST /v1/nexus/convert/verify-provenance` |
| V | CAP-197 | Scan the vocabulary of a GGUF file for tokens with control or bidirectional characters | `POST /v1/nexus/convert/tokenizer-scan` |

## 2. How it works

```mermaid
flowchart LR
  S[POST sweeps/step + finding] --> L[(".sweeps/sweeps.sqlite<br/>ledger + verdicts + cursor")]
  S --> C[".sweeps/id.nxckpt<br/>atomic checkpoint"]
  S --> D[saturation detector]
  D -->|quiet window full| P[pause the sweep]
  L --> F[sweeps/id/findings, drift]
  L --> R[sweeps/id/restore after restart]
  G[growth/consolidate options] --> T[licence gate, scrub, curriculum, pairs, then the existing trainer]
  V[convert/stream] --> N[done event with signed statement]
  N --> K[convert/verify-provenance]
```

The code is in `crates/nexus-runtime/src/fourth_mode_live.rs` (Domain II glue), `xiv_growth.rs` (`consolidate`),
`xiv_models.rs` (convert routes) and `fourth_mode_assimilation.rs` (digest forms of the signing functions).

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A sweep id or preset name reaches a file path | `validate_sweep_id` allow-list; preset names `[A-Za-z0-9 _-]` up to 64; the folder is `<models>/.sweeps`, mode 0700 | CWE-22, CWE-732 |
| SQL built from finding text | parameterised statements only; the verdict row number comes from SQLite | CWE-89 |
| A bad finding half-applies a step | the finding is validated (confidence 0..=1, text up to 8 KiB) before the sweep moves | CWE-20 |
| Torn checkpoint after a crash | temp file, fsync, rename, integrity tag | CWE-367, NIST CP-10, SI-7 |
| Unbounded memory | at most 128 saturation windows, window at most 4,096, 10,000 findings per answer | CWE-400 |
| Anyone on the network reaches the routes | all of them sit under existing management prefixes (`/v1/nexus/sweeps/`, `/v1/nexus/convert/`, `/v1/nexus/growth/`), so the local request gate and the management token apply | CWE-306, `docs/features/local-request-gate.md` |
| A forged or stale conversion statement | Ed25519 signature, linked steps, trusted signer list, output digest recomputed from the file by streaming; the 422 answer does not say which part differed | CWE-345, CWE-209, NIST SC-13 |
| Terminal escape in a token | flagged token text is returned escaped (`{:?}`) | CWE-150 |
| Private text trained into a shared cell | `scrub_pii` runs before training when asked; `accepted_licences` keeps unlicensed rows out | CWE-359, CWE-1357 |

## 4. How to use it

```bash
# a sweep that records findings and stops itself after 5 quiet steps
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -d '{"sweep_id":"audit-1","workspace_id":"w","policy":"incremental_turns","config":{"total_model_b":20,"core_trunk_b":0.1,"slice_size_b":1,"concurrency_m":2,"quorum_mode":"single_slice"}}' http://127.0.0.1:11434/v1/nexus/sweeps/start
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -d '{"sweep_id":"audit-1","stop_when_saturated":5,"finding":{"slice_id":1,"target_symbol":"parse","cwe_or_category":"CWE-79","summary":"unescaped","epistemic_confidence":0.8,"proof_artifact_id":"p1"}}' http://127.0.0.1:11434/v1/nexus/sweeps/step
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -d '{"consolidate":true}' http://127.0.0.1:11434/v1/nexus/sweeps/audit-1/findings
```

Use the port of your runtime (see `docs/features/nexus-runtime.md`). `vulnerable:false` on a step records the finding
as a cleared symbol, which is what makes a contradiction visible.

## 5. Dependencies

No new crate. `rusqlite`, `ring`, `sha2` and `regex` were already in the runtime. CVE check: no dependency added, so no new lookup was needed.

## 6. Limitations and known risks

- The saturation window is kept in memory; a restart starts a new quiet window.
- The signing key is created when the runtime starts, so a statement made before a restart verifies only on that
  runtime, or on another one that lists its public key in `NEXUS_SWEEP_TRUSTED_KEYS`. A long-lived signing key is a decision for the owner.
- `tokenizer-scan` runs the static checks only. The embedding-norm and corpus checks need the embedding matrix and a
  reference corpus; the answer names them under `checks_not_run`.
- `restore` needs the slice configuration the sweep was started with.
- A PII scrub is pattern based and does not find every personal detail.

## 7. Rows of Domains I, II, IV and V that were not connected here

The audit lists 33 ticked base rows of Domain I, 34 of II, 34 of IV and 35 of V that no shipped program reaches. This pull request connects 7 of Domain II, 3 of IV and 3 of V. The rest, by group:

- **Domain I (file format and layout):** the pieces are used inside converters and loaders in `nexus-ollama`, whose
  own tests already cover them; the missing piece is a command that runs them on a real file (for example a check for
  `.nxm` files that rebuilds a damaged cell, CAP-027). Not done here, because a route for it needs a parity file
  format that no converter writes yet. No empty route was added.
- **Domain II rows that need a second machine or a GPU** (CAP-057, 078, 079, 080): they need peers or hardware; see the PC list.
- **Domain IV rows that need a trained cell or a second host** (CAP-128 reflex compiler, 130 layer insertion,
  132 anchor alignment, 139 and 151 federated merging): no live trainer calls them yet.
- **Domain V rows that duplicate a live feature under another name** (CAP-161 Ollama discovery, CAP-188 reverse export,
  CAP-163 shard ingestion): `convert/stream` and `convert/export-legacy` already do this with the code in
  `nexus-ollama`. Joining the two implementations is a refactor, not a new connection.

This split was made from the audit and a read of the hosts; rows not named above were not individually judged.

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `findings` answer 400 "sweep id must be ..." | the id has a character outside `[A-Za-z0-9_.-]` or starts with a dot | use a plain id |
| `restore` 400 "checkpoint does not match" | wrong `total_model_b` or `slice_size_b` | send the configuration of the start call |
| `restore` 404 | no step ever saved a cursor for that id in this models folder | start the sweep again |
| step 400 "Sweep ... is paused" after saturation | the auto-stop paused it | `POST /v1/nexus/sweeps/{id}/resume` |
| `verify-provenance` 422 | file changed, forged statement, or the statement came from another runtime key | convert again, or add the key to `NEXUS_SWEEP_TRUSTED_KEYS` |

## 9. Test evidence

`crates/nexus-runtime/tests/fourth_mode_live_connect.rs` (5 tests over HTTP). Run folder: see the entry in
`docs/CHANGELOG.md` for 2026-12-26 once the run is archived.
