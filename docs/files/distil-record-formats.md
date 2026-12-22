# Distillation and LoRA job records

> Written and read by [`nexus-distil`](../commands/nexus-distil.md). Feature:
> [autonomous-distillation](../features/autonomous-distillation.md). Security: CWE-347 (signatures), CWE-345 (chains, fork
> proof), CWE-20 / CWE-400 (exact fields, 64 KiB cap before parsing), NIST AU-10.

A record is canonical JSON (sorted keys, no spaces, whole numbers only) with four fields. A file whose bytes are not exactly
canonical is refused, so one record has one content id. The plan, the result and the checks of a kept adapter can travel
with it in a community package
([share-package-format, section 4d](share-package-format.md#4d-signed-test-records-evidence-kinds-lora-and-model-csh-28)).

| Field | Content |
|---|---|
| `format` | One of the four names below; also the signature's domain, so a signature never fits another kind |
| `chain` | `seq` (0, 1, 2, ...), `prev` (content id of the signer's record before it, absent at 0), `created_at` (UTC) |
| `body` | See below |
| `sig` | Ed25519, optionally with ML-DSA-65 (FIPS 204) |

Two valid records of one signer with the same `seq` prove a fork. All of that signer's records then stop counting.

Values ending in `_micro` are millionths.

## `nexus-distil-plan-v1`: who should teach whom

| Field | Meaning |
|---|---|
| `teacher`, `student` | `cid`, `name`, `licence` |
| `signature`, `axis` | Model type (`t2t`) and skill (`math`, `coding`, ...) |
| `reach` | `local` (100 items, one producer) or `network` (300 items, two agreeing producers) |
| `evidence` | Per benchmark: `benchmark`, `items`, and the content ids of both benchmark records |
| `wins`, `losses`, `items`, `gain_micro` | Items the teacher or the student did better on, all shared items, mean gain |
| `scope`, `duties` | Licence decision: `local_only` or `shareable`, and what the result must carry |
| `mode` | `logits` or `answers` |
| `generation` | 1 when the teacher was not distilled itself |

A plan whose numbers do not prove the teacher better is not a valid record. `nexus-distil audit` recomputes it from the cited
benchmark records.

## `nexus-distil-result-v1`: what training did

`plan_cid` and `run`, the report of [`nexus-runtime distil`](../commands/distil.md):

| Field | Meaning |
|---|---|
| `mode`, `settings` | Every setting that changes the result, including `text` (`teacher` or `reference`) |
| `teacher_base`, `student_base` | SHA-256 of the model files |
| `train_sha256`, `heldout_sha256`, `train_rows`, `heldout_rows` | Digests of both row files and the rows used |
| `loss_before_micro`, `loss_after_micro` | Mean held-out loss of the student |
| `answers` | `n`, `before`, `after`: checked answers, when measured. Optional `wins` and `losses`, both or neither: the same rows compared one by one ([below](#answers-row-by-row)) |
| `kept`, `reason`, `adapter_cid` | The decision. `kept` with numbers that fail the gate is refused |
| `overlap_checked`, `rows_removed` | Whether benchmark items were compared, and the rows left out |
| `hardware`, `wall_ms` | Shown, never compared |

Dropped runs are recorded too, so nobody repeats them.

### Answers, row by row

| Field | Meaning |
|---|---|
| `n` | Held-out rows the student answered, the same rows before and after the lesson |
| `before`, `after` | Right answers without and with the adapter |
| `wins` | Rows that were wrong before and right after |
| `losses` | Rows that were right before and wrong after |

The four counts must fit together: `wins` is at most `n - before`, `losses` at most `before`, and
`before + wins = after + losses`. A record that breaks this, or carries only one of `wins` and `losses`, is refused
(`bad_answers`).

**The gate with them.** `kept` is refused only when the losses are clearly more than the wins: `losses > wins` and
`(losses - wins)² × 10000 > 38416 × (losses + wins)`. That is the Wilson 95 % bound above one half (38416 = 1.96² × 10000),
in whole numbers, so every reader decides alike. Four losses against no win are clear, three are not; 337 against 288 lies
exactly on the bound and is not clear.

**Without them** (records written before 2026-12-22, or by a writer that only counts): `kept` is refused when `after` is
below `before`. The older records keep their bytes and their content ids.

## `nexus-distil-check-v1`: a second measurement

`result_cid`, `heldout_sha256`, own `loss_before_micro`, `loss_after_micro`, `answers`, `agrees`, `hardware`. A result is
confirmed when another admitted key signed an agreeing check.

## `nexus-lora-job-v1`: a request for LoRA training

| Field | Meaning |
|---|---|
| `base_cid` | The model to train on |
| `distil` | Only for distillation: `plan_cid`, `mode` |
| `data` | `sha256`, `bytes`, `rows`, `class` (`private`, `trusted`, `public`). The data itself is never in the record |
| `placement` | `local`, `trusted`, `open` |
| `providers` | Keys that may train a `trusted` job |
| `settings`, `needs` | Training settings; memory, disk, hours and an optional minimum benchmark score on the provider's hardware |
| `price_cap`, `expires_at` | Most credits paid, last moment to start |

**The provider can read the training data.** The record therefore refuses `private` data anywhere but `local`, and anything but
`public` data for `open`. An `open` job's minimum score must be confirmed by an admitted peer.

## Changing a format

A new field needs a new format name, because old readers refuse unknown fields. Keep the shared test vectors of the Go
reader (plan row DST-10) in step.
