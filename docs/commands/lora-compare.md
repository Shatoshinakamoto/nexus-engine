# `nexus-runtime lora-compare`

> Feature: [lora-training-service](../features/lora-training-service.md#repeating-a-job). The step before:
> [`nexus-distil repeat`](nexus-distil.md#repeating-a-job). Record:
> [`nexus-lora-replay-v1`](../files/distil-record-formats.md#nexus-lora-replay-v1-two-machines-the-same-training). Security:
> CWE-345 (exact bytes, both ways), CWE-20 (header and values checked), CWE-400 (size caps), NIST SI-7, AU-10.

Compares the adapters that two machines trained for the same job of yours and signs what it found. Runs as an ordinary user,
on the CPU, without the base model and without network, in about a second.

```text
nexus-runtime lora-compare --first CID --first-adapter FILE --second CID --second-adapter FILE --ledger DIR --key-dir DIR [--pq]
```

| Flag | Default | What it does |
|---|---|---|
| `--first`, `--second` | required | Content ids of the two results. You must have accepted both with [`lora-accept`](lora-accept.md) |
| `--first-adapter`, `--second-adapter` | required | Their adapter files; the bytes must be the ones the signed results name |
| `--ledger`, `--key-dir` | required | The folders you signed the jobs with |
| `--pq` | off | Also signs with ML-DSA-65 |

Exit codes: 0 the comparison was signed (**look at `agrees`**), 1 nothing was signed, with a code below, 2 wrong usage.
`NEXUS_REQUIRE_PQ=1` refuses records without a post-quantum signature.

## Output

| Field | Meaning |
|---|---|
| `agrees` | The two machines did the same training, as far as this check can see |
| `same_weights` | Every number is the same. Expected when both have the same kind of processor |
| `distance` | `worst_micro`: how far the two changes are apart in the weight matrix where it is most, in millionths of the larger change; `worst_target`: that matrix; `overall_micro`: the same over all `targets` matrices together |
| `limit_micro` | 20,000 (2 %). [Where it comes from](../features/lora-training-service.md#repeating-a-job) |
| `first`, `second` | `provider`, `result_cid`, `repeated` (`agrees` or `disputed`), and the provider's `standing` after this comparison: `accepted`, `rejected`, `disputed` |
| `replay_cid` | The signed record |

`agrees: false` does not say **which** machine did something else. Until a third machine agrees with one of them, the job
counts neither for nor against either provider, and `nexus-distil share` refuses the adapter.

## Codes

| Code | Meaning | Fix |
|---|---|---|
| `result_unknown`, `not_a_result` | The content id is not a result in this ledger | Take the ids from `nexus-distil show` |
| `not_your_job`, `no_verdict`, `not_accepted` | Not your job, or not accepted by you | Run `lora-accept` for both first |
| `same_provider` | One machine did both | Order another repeat |
| `other_training` | The two jobs differ in model, data or settings | Compare a result with its own repeat |
| `already_compared` | There is a signed comparison of these two | `nexus-distil show` |
| `adapter_differs` | The file is not the one the signed result names | Use the file `lora-accept` wrote |
| `other_settings` | The adapters have other matrices, ranks or scales than each other | The files do not belong to the same job |
| `not_finite` | An adapter holds a value that is not a number | Do not use it |

## Example

```bash
nexus-runtime lora-compare --first bafk...a --first-adapter accepted.nxu --second bafk...b --second-adapter second.nxu \
  --ledger ledger --key-dir keys
```
