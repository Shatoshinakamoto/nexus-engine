# `nexus-runtime lora-accept`

> Feature: [lora-training-service](../features/lora-training-service.md). The other side:
> [`lora-provider`](lora-provider.md). Records: [distil-record-formats](../files/distil-record-formats.md). Security: CWE-345
> (bytes, settings and data by signature), CWE-20 (update verifier), NIST SI-7, AU-10.

Checks what a provider sent back for your job, measures the adapter on rows the provider never saw, signs a verdict into your
ledger and copies the adapter only when it helps. Runs as an ordinary user, on the CPU, without network.

```text
nexus-runtime lora-accept --job FILE --from DIR --model FILE --data FILE --heldout FILE --ledger DIR --key-dir DIR --out FILE
                          [--check-answers N] [--max-new N] [--max-resident-mb N] [--pq] [--growth-limits FILE]
```

| Flag | Default | What it does |
|---|---|---|
| `--job` | required | Your signed job record, `LEDGER/<job cid>.json` |
| `--from` | required | The provider's folder with `result.json`, `adapter.nxu`, `adapter.nxr`, or a copy of its whole outbox, in which the folder named after the job is used. Untrusted |
| `--model` | required | Your copy of the base model. It must be the one the job names |
| `--data` | required | The training data you sent, unchanged |
| `--heldout` | required | JSONL rows `{"prompt", "answer"}` that were **not** in that data; at least 100 for a check that means something |
| `--ledger`, `--key-dir` | required | The folders you signed the job with. `nexus-distil release` put the provider's claim into this ledger |
| `--out` | required | New file for the accepted adapter |
| `--check-answers` | 100 | 0..=2000. The model answers this many held-out rows without and with the adapter; an adapter that clearly loses answers is refused, and the check then ends early. Slow, but the loss alone says little about answers: 0 can accept an adapter that makes them worse |
| `--max-new` | 384 | 1..=1024. Longest answer in tokens |
| `--max-resident-mb` | 3/4 of free memory | Memory for the model's weights; above it one layer is held at a time |
| `--pq` | off | Also signs the verdict with ML-DSA-65 |
| `--growth-limits` | `NEXUS_GROWTH_LIMITS`, else your file | Its free disk space is kept (10 GiB unless you change it) |

Exit codes: 0 the check ran (**look at `state`**: a rejected adapter is a completed check), 1 no verdict, with a code below, 2 wrong
usage. `NEXUS_REQUIRE_PQ=1` refuses records without a post-quantum signature.

## Output

| Field | Meaning |
|---|---|
| `state` | `accepted`; `rejected`; `not_trained` (the provider itself reported no adapter; nothing is signed) |
| `reason` | `accepted`; `loss_gain_too_small` (under 1 % on your rows); `answers_got_worse`; `not_as_ordered` (other settings or other data than the job says); or the code of the update verifier, for example `norm_too_large`, `wrong_base` |
| `loss` | `before_micro`, `after_micro`: your own measurement, in millionths |
| `answers`, `answers_verdict` | Counts row by row and what they prove: `better`, `worse`, `no_clear_difference` |
| `largest_change` | Largest share by which the adapter changes one weight matrix |
| `standing` | How many of this provider's jobs you accepted and rejected so far. `nexus-distil claims` orders by it |
| `adapter` | The file you may now use. It is not switched on |
| `result_cid`, `verdict_cid`, `provider` | The signed records and the provider's key |

`accepted` means: better on your rows by loss, and not clearly worse in the answers you checked. It does not mean that a gain in
answers is proven; that is `answers_verdict: better`.

## Codes

No verdict is signed for these, because they say nothing certain about the provider's work:

| Code | Meaning | Fix |
|---|---|---|
| `out_exists` | The output file exists | Choose another name |
| `disk-floor: ...` with three numbers | Less would stay free than the [growth limits](../configuration/growth-limits.md) keep. Checked before the measurement | Free space, or lower the limit |
| `not_your_job`, `job_not_in_ledger` | Another key or ledger | Use the folders you signed the job with |
| `claim_not_released` | The result answers a claim you did not release data to | Check that the folder is the chosen provider's |
| `other_job`, `other_claim`, `not_named` | The result belongs to another job or comes from another key | As above |
| `provider_forked` | The provider signed two histories | Do not use this provider |
| `already_judged` | This result has a verdict | - |
| `adapter_differs`, `receipt_differs` | The files are not the ones the signed result names | Copy the folder again |
| `data_differs`, `model_differs` | Your file is not the one the job names | Use the original file |
| `heldout_was_sent` | A held-out question was in the data you sent | Use other rows |
| `no_usable_heldout_rows` | All rows are longer than the trainer accepts | Use shorter rows |
| `adapter_expired` | More than 720 hours since training | Sign a new job |

## Examples

```bash
# Loss only: minutes
nexus-runtime lora-accept --job ledger/<job_cid>.json --from back/ --model base.gguf --data train.jsonl \
  --heldout mine.jsonl --ledger ledger --key-dir keys --out accepted.nxu
# Also 200 answers, with at most 2 GiB of weights in memory
nexus-runtime lora-accept --job ledger/<job_cid>.json --from back/ --model base.gguf --data train.jsonl \
  --heldout mine.jsonl --ledger ledger --key-dir keys --out accepted.nxu --check-answers 200 --max-resident-mb 2048
```
