# Distillation and LoRA job records

> Written and read by [`nexus-distil`](../commands/nexus-distil.md). Feature:
> [autonomous-distillation](../features/autonomous-distillation.md); data hand-over:
> [lora-data-handover](../features/lora-data-handover.md); training for others:
> [lora-training-service](../features/lora-training-service.md). Security: CWE-347 (signatures), CWE-345 (chains, fork
> proof), CWE-20 / CWE-400 (exact fields, 64 KiB cap before parsing), CWE-311 (sealed data), NIST AU-10, SC-8, SC-13.

A record is canonical JSON (sorted keys, no spaces, whole numbers only) with four fields. A file whose bytes are not exactly
canonical is refused, so one record has one content id. The plan, the result and the checks of a kept adapter, or
the result and the verdicts of a training job, can travel with it in a community package
([share-package-format, section 4d](share-package-format.md#4d-signed-test-records-evidence-kinds-lora-and-model-csh-28)).

| Field | Content |
|---|---|
| `format` | One of the nine record names below; also the signature's domain, so a signature never fits another kind |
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
| `mode`, `settings` | Every setting that changes the result, including `text` (`teacher`, `reference` or `student`; programs before 2026-12-26 refuse a record with `student`) |
| `teacher_base`, `student_base` | SHA-256 of the model files |
| `train_sha256`, `heldout_sha256`, `train_rows`, `heldout_rows` | Digests of both row files and the rows used |
| `loss_before_micro`, `loss_after_micro` | Mean held-out loss of the student: on the rows' own answers with `text: reference`, else on text of the kind the lesson taught |
| `answers` | `n`, `before`, `after`: checked answers, when measured. Optional `wins` and `losses`, both or neither: the same rows compared one by one ([below](#answers-row-by-row)) |
| `kept`, `reason`, `adapter_cid` | The decision. `kept` with numbers that fail the gate is refused |
| `overlap_checked`, `rows_removed` | Whether benchmark items were compared, and the rows left out |
| `hardware`, `wall_ms` | Shown, never compared |

Dropped runs are recorded too, so nobody repeats them.

### Answers, row by row

| Field | Meaning |
|---|---|
| `n` | Held-out rows the student answered, the same rows before and after the lesson. Smaller than `check_answers` when the check ended early on a clear loss |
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
| `data` | `sha256`, `bytes`, `rows`, `class` (`private`, `trusted`, `public`), and optionally `heldout_rows`. The data itself is never in the record |
| `placement` | `local`, `trusted`, `open` |
| `providers` | Keys that may train a `trusted` job, sorted, none twice (`bad_providers`) |
| `settings`, `needs` | Training settings; memory, disk, hours and an optional minimum benchmark score on the provider's hardware |
| `price_cap`, `expires_at` | Most credits paid, last moment to start |

**The provider can read the training data.** The record therefore refuses `private` data anywhere but `local`, and anything but
`public` data for `open`. An `open` job's minimum score must be confirmed by an admitted peer.

`heldout_rows` (since 2026-12-26) says that the last so many rows of the data are not trained on: the provider measures the
loss on them before and after. At least 1, and fewer than `rows`. Providers of the training service refuse a job without it
(`no_heldout_rows`). A job without the field keeps its bytes and its content id.

A complete `job-spec.json` for `nexus-distil job`, which signs it. The numbers are whole numbers:

```json
{
  "base_cid": "bafy...",
  "data": {"sha256": "<64 hex characters>", "bytes": 48211, "rows": 160, "class": "public", "heldout_rows": 24},
  "placement": "open",
  "providers": [],
  "settings": {"steps": 100, "batch": 1, "rank": 8, "alpha_milli": 16000, "lr_nano": 200000, "max_seq": 512, "seed": 1, "top_k": 0},
  "needs": {"ram_mb": 2048, "vram_mb": 0, "disk_mb": 256, "max_hours": 2},
  "price_cap": 0,
  "expires_at": "2027-01-31T00:00:00Z"
}
```

- `base_cid` is printed by `nexus-share cid MODEL`, `sha256` by `sha256sum train.jsonl`, and `bytes` and `rows` are the size and
  the lines of that file.
- `alpha_milli` is alpha times 1,000, `lr_nano` the learning rate times 1,000,000,000 (200000 = 0.0002). `top_k` stays 0; it is
  for distillation.
- A provider with default settings takes at most 2 hours and trains on the processor (`vram_mb` 0).
- For named machines: `"class": "trusted"`, `"placement": "trusted"` and their keys in `providers`, sorted.

## `nexus-lora-claim-v1`: a provider takes a job

| Field | Meaning |
|---|---|
| `job_cid` | The job |
| `data_key` | Content id of the provider's [data key statement](#nexus-lora-datakey-v1-a-providers-data-key), signed by the same key as the claim. The data is sealed to it |
| `valid_until` | The provider starts only when the data is there before this moment; at most seven days after `created_at` |
| `host_card` | Only when the job asks for a benchmark score: content id of the signed `nexus-bench-host-v1` card of the provider's machine |

A claim is a promise, not a right to the data: the requester decides which claim gets it.

## `nexus-lora-result-v1`: what the provider's training did

| Field | Meaning |
|---|---|
| `job_cid`, `claim_cid` | What it answers. The signer must be the signer of the claim |
| `loss` | `before_micro`, `after_micro` on the job's held-out rows; absent when training did not finish |
| `kept`, `reason` | `kept` is refused when the loss does not pass the gate (at least 1 % lower). Otherwise a [fixed code](../commands/lora-provider.md#reasons), at most 64 characters `a-z_` |
| `adapter_cid`, `receipt_cid` | Raw content ids (`bafk...`) of the `.nxu` and the `.nxr` file; present exactly when `kept` |
| `data_wiped` | The provider's word that it removed the data. Nobody else can check it |
| `hardware`, `wall_ms` | Shown, never compared |

Every claimed job whose data arrived gets a result, failures included.

## `nexus-lora-verdict-v1`: the requester's own measurement

| Field | Meaning |
|---|---|
| `result_cid` | The result it judges. Counts only when signed by the key that signed the job |
| `heldout_rows` | Rows the requester measured on, which the provider never saw; 0 when the adapter was refused before measuring |
| `loss`, `answers` | As in a distillation result, measured by the requester; `loss` is absent exactly when `heldout_rows` is 0 |
| `accepted`, `reason` | `accepted` is refused when the numbers do not pass the gate. Otherwise a [fixed code](../commands/lora-accept.md#output) |

A provider's standing is the count of accepted and rejected results, one verdict per result, signed by requesters the reader
believes. A result whose repeat disagrees counts as `disputed` instead, see the next record.

## `nexus-lora-replay-v1`: two machines, the same training

Signed by the requester with [`nexus-runtime lora-compare`](../commands/lora-compare.md) (plan row LTS-7).

| Field | Meaning |
|---|---|
| `result_cid`, `second_cid` | The two results. Both must be accepted by the signer, answer jobs of the signer for the same model, data and settings, and come from different providers; otherwise the record says nothing about anybody's standing |
| `same_weights` | Every number is the same; `distance_micro` is then 0 |
| `distance_micro` | How far the two weight changes are apart in the matrix where it is most, relative to the larger change of that matrix. 0 to 2,000,000 |
| `agrees` | True exactly when `distance_micro` is at most 20,000 (`bad_agrees`) |

A result is `disputed` while every comparison of it disagrees, and settled by the first one that agrees.

## `nexus-distil-effect-v1`: benchmark scores without and with an adapter

Signed with [`nexus-distil effect`](../commands/nexus-distil.md#before-and-after) (plan row DST-8).

| Field | Meaning |
|---|---|
| `result_cid` | The distillation or LoRA job result that made the adapter |
| `base_cid`, `adapter_cid` | Model id of the runs before and of the runs after. The adapter's own content id is the model id of its runs, so they never count for the plain model |
| `taught` | The taught skill: `axis`, `runs` (per benchmark `benchmark`, `items`, `before_result`, `after_result`), `items`, `wins`, `losses`, `gain_micro`, `change` |
| `others` | The same for every other skill that was measured, at least one, sorted by name |
| `improved` | True exactly when `taught` is `better` and none of `others` is `worse` |

`change` is `better`, `worse` or `no_clear_difference` and has to follow from the counts (`bad_change`); a gain needs at least
100 questions. `nexus-distil audit --effect` recomputes the counts from the cited benchmark records.

## `nexus-lora-datakey-v1`: a provider's data key

The file `distil-data-key.json` that a provider gives to requesters (plan row LTS-2). Canonical JSON with `format`, `body`
and `sig`. It is **not** a ledger record: it has no `chain`, and a newer one simply replaces it. At most 32 KiB.

| Field of `body` | Meaning |
|---|---|
| `suite` | `mlkem768-x25519-hkdfsha256-aes256gcm-64k-v1`. Any other value is refused |
| `x25519` | X25519 public key, 64 lowercase hex characters |
| `mlkem768` | ML-KEM-768 encapsulation key (FIPS 203), 2,368 lowercase hex characters |
| `created_at`, `expires_at` | Validity, UTC; at most 366 days apart. A requester seals only inside it (5 minutes of clock difference allowed) |

The signer is the provider's signing key, the one a job names in `providers`. The statement's content id (`data_key`) names
this key in a package. Example with shortened values:

```json
{"body":{"created_at":"2026-12-22T14:39:05Z","expires_at":"2027-01-21T14:39:05Z","mlkem768":"5a1c...","suite":"mlkem768-x25519-hkdfsha256-aes256gcm-64k-v1","x25519":"9f3e..."},"format":"nexus-lora-datakey-v1","sig":{"public_key":"...","signature":"..."}}
```

The private half is `distil-data-key.bin` in the same folder: 7 bytes `NXLDK1\n`, the X25519 private key (32 bytes), the
ML-KEM-768 decapsulation key (2,400 bytes) and its encapsulation key (1,184 bytes); 3,623 bytes, owner-only, refused when
other accounts can read it or when its two halves do not belong together. Never copy it to another machine and never put it
in a repository or a backup that others can read.

## `nexus-lora-offer-v1`: a provider offers its machine on a training board

The file `outbox/offer.json` of `nexus-runtime lora-provider` (plan row LTS-6). Same outer form as the data key statement: no
`chain`, at most 32 KiB; the board keeps the newest offer of each signer. Rust: `crates/nexus-distil/src/advert.rs`; Go:
`P2P-AI-Nodes/Go/sharepkg/loraservice.go` in nexus-p2p-network.

| Field of `body` | Meaning |
|---|---|
| `board` | Id of the one board it is meant for, 32 lowercase hex characters |
| `account` | Id of the API key at that board that posts for the provider and receives its credits, 1 to 64 of `A-Z a-z 0-9 _ -` |
| `data_key` | Content id of the provider's data key statement |
| `host_card` | Optional: content id of a benchmark card of this machine |
| `bases` | Content ids of the models it trains on, sorted, at most 64; empty means not said |
| `open` | Whether it takes public jobs of requesters it does not know |
| `price` | Credits it asks for an accepted adapter, 0 to 2^53 - 1 |
| `max_hours` | 1 to 24 |
| `ram_mb`, `vram_mb`, `disk_mb` | What it gives one job, 0 to 67,108,864 each |
| `created_at`, `expires_at` | Validity, UTC; at most 30 days apart |

The signer is the key that claims jobs and signs results. Because the signed text names board and account, nobody can post a
copy under another account or on another board. It holds no address, no host name and no user name. Refusal codes: `bad_<field>`
and `bad_validity`, the same in both languages.

## `nexus-lora-data-v1`: a sealed data package

One binary file, written by `data-seal` and read by `data-open`:

| Bytes | Content |
|---|---|
| 12 | `NXLORADATA1\n` |
| 4 | Length of the header, big-endian; 2..=32,768 |
| header | Canonical JSON with `format`, `body`, `sig`, signed by the requester |
| rest | The data in chunks of 65,536 plain bytes (the last one shorter), each followed by its 16-byte AES-GCM tag |

| Field of `body` | Meaning |
|---|---|
| `suite` | As above |
| `job_cid` | Content id of the signed `nexus-lora-job-v1` record |
| `from`, `to` | Signing keys of the requester (must be the header's and the job's signer) and of the provider |
| `data_key` | Content id of the provider's data key statement |
| `epk` | The requester's one-time X25519 public key, hex |
| `ct` | The ML-KEM-768 ciphertext, 2,176 hex characters |
| `bytes` | Plain size; must equal the job's `data.bytes`. The package is exactly `16 + header + bytes + 16 × chunks` bytes long |
| `created_at` | UTC |

Key: `HKDF-SHA256(salt = "NEXUS-LORA-DATA-V1 salt", secret = ML-KEM secret || X25519 secret)`, expanded with
`"NEXUS-LORA-DATA-V1 aes-256-gcm key\n" || SHA-256(header without sig)` to 32 bytes. Chunk `i` (from 0) uses AES-256-GCM with
the nonce `00 00 00 || i as 8 bytes big-endian || 01 for the last chunk, else 00` and `SHA-256(header without sig)` as
additional authenticated data. The plain content must have the SHA-256 of the job's `data.sha256`.

The header is readable by anyone who holds the package: it shows the job and both signing keys, never the data.

## Changing a format

A new field needs a new format name, because old readers refuse unknown fields. `heldout_rows` is the one exception so far:
it was added to `nexus-lora-job-v1` before the first program existed that trains a job of another machine. A program from before 2026-12-26
refuses a job that carries it, and a ledger folder that holds a claim, a result, a verdict, a replay or an effect
(`unknown_format`): update
every program that shares a ledger. Keep the shared test vectors of the Go
reader (plan row DST-10) in step. A new set of algorithms for the hand-over gets a new `suite` name next to the old one;
readers refuse a suite they do not know and never fall back to a weaker one (CWE-757).
