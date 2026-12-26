# `nexus-distil`

> Feature: [autonomous-distillation](../features/autonomous-distillation.md) and
> [lora-data-handover](../features/lora-data-handover.md) and
> [lora-training-service](../features/lora-training-service.md). Records:
> [distil-record-formats](../files/distil-record-formats.md). Training: [`nexus-runtime distil`](distil.md). Security: CWE-347
> (signatures), CWE-345 (chains, gate), CWE-400 (caps), CWE-732 (owner-only key), CWE-311 (sealed training data), NIST AU-10,
> AC-4, SC-8.

Lists which model should teach which, signs the plan, records what training did, keeps a ledger that any machine can
merge and check, hands the training data of a LoRA job to one provider in encrypted form, has a job repeated on a second
machine, compares benchmark scores without and with an adapter, and prepares an accepted adapter for the community hub. Runs
as an ordinary user and makes no network connections.

```text
nexus-distil pairs RESULT... --models FILE [--signature t2t] [--network] [--share-yes] [--demand AXIS=SHARE,...]
                   [--ledger DIR] [--believe HEX,...] [--require-pq]
nexus-distil plan RESULT... --models FILE --ledger DIR --key-dir DIR [--student CID] [--teacher CID] [--axis AXIS]
                   [--mode logits|answers] [options of pairs] [--pq]
nexus-distil pilot RUN...
nexus-distil result --plan CID --run FILE --ledger DIR --key-dir DIR [--pq]
nexus-distil check --result CID --run FILE --ledger DIR --key-dir DIR [--pq]
nexus-distil effect RESULT... --result CID --ledger DIR --key-dir DIR [--axis AXIS] [--signature t2t] [--pq]
                   [--require-pq]
nexus-distil audit RESULT... --plan CID --ledger DIR [--share-yes] [--require-pq]
nexus-distil audit RESULT... --effect CID --ledger DIR [--signature t2t] [--require-pq]
nexus-distil job SPEC --ledger DIR --key-dir DIR [--pq]
nexus-distil claims JOB OFFER... --ledger DIR [--key-dir DIR] [--believe HEX,...] [--admitted HEX,...]
                   [--providers HEX,...] [--again] [--require-pq]
nexus-distil release JOB OFFER... --data FILE --out FILE --ledger DIR --key-dir DIR --release-yes
                   [options of claims] [--pq]
nexus-distil repeat RESULT-CID --ledger DIR --key-dir DIR [--share-permille N] [--pq] [--require-pq]
nexus-distil share RESULT-CID --adapter FILE --title TEXT --base-name NAME --out DIR --ledger DIR --key-dir DIR
                   [--base-licence ID] [--licence-file FILE] [--leak-yes] [--share-yes] [--no-records] [--require-pq]
nexus-distil show --ledger DIR [--admitted HEX,...] [--require-pq]
nexus-distil lineage CID --ledger DIR [--require-pq]
nexus-distil import RECORD... --ledger DIR [--require-pq]
nexus-distil export --ledger DIR --out-dir DIR [--require-pq]
nexus-distil overlap --items FILE --prompts FILE
nexus-distil answer-rows --gain-percent N [--differ-percent N] [--power 80|90]
nexus-distil data-key --key-dir DIR [--days N] [--new] [--pq] [--require-pq]
nexus-distil data-seal JOB --data FILE --to STATEMENT --out FILE --key-dir DIR --release-yes [--pq] [--require-pq]
nexus-distil data-open JOB --package FILE --out FILE --key-dir DIR [--max-mb N] [--require-pq]
nexus-distil data-wipe JOB --file FILE [--require-pq]
```

`RESULT` is a signed `nexus-bench` result file or a folder of them. `RUN` is the `--report` of `nexus-runtime distil`.
`JOB` is a signed LoRA job record file (`LEDGER/<job cid>.json`, written by `job`). `OFFER` is a file or a folder that a
provider sent back for it (its `outbox/<job cid>` folder). `STATEMENT` is a provider's `distil-data-key.json`.

## Commands

| Command | What it does |
|---|---|
| `pairs` | All proven pairs in the order they are worth training, the teachers to try in a pilot, and every undecided pair with the benchmark runs that are missing |
| `plan` | Signs a plan for the first pair that passes the filters |
| `pilot` | Compares the reports of short trial runs and names the teacher that helped most |
| `result` | Signs the report of a finished run for a plan, kept or dropped |
| `check` | Signs your own measurement of somebody else's result; the job must be the same in every setting |
| `effect` | Compares the benchmark runs of the plain model with those of the model with the adapter, question by question, and signs what changed ([below](#before-and-after)) |
| `audit` | Recomputes a plan (`--plan`) or an effect record (`--effect`) from the benchmark records it cites |
| `job` | Signs a LoRA training request ([fields](../files/distil-record-formats.md#nexus-lora-job-v1-a-request-for-lora-training)) |
| `claims` | Requester: which provider would get the data of `JOB`, and why the other claims do not count ([order](../features/lora-training-service.md#2-how-it-works)). Changes nothing |
| `release` | Requester: makes that choice, seals the data to the chosen provider's key and keeps its claim in the ledger, where `nexus-runtime lora-accept` looks for it. Needs `--release-yes` |
| `repeat` | Requester: draws whether the accepted result `RESULT-CID` is checked by a second machine and, if so, signs the same job again ([below](#repeating-a-job)) |
| `share` | Prepares an accepted adapter as a folder for `nexus-share pack` ([below](#sharing-an-adapter)). Sends and signs nothing |
| `show` | Signers, their chains, and all counted records with their confirmation |
| `lineage` | Who taught this model, back to the first teacher, with the licence duties |
| `import`, `export` | Exchange records with other machines as files; the order does not matter |
| `overlap` | Finds training prompts that repeat benchmark items (exit 1, line numbers) |
| `answer-rows` | How many held-out questions a lesson's answer check needs before a gain of `--gain-percent` points shows. Reads no file and signs nothing |
| `data-key` | Provider: shows this machine's data key statement and makes the key on first use; `--new` replaces it ([hand-over](#data-hand-over)) |
| `data-seal` | Requester: encrypts the data file of a job for one provider's data key. Needs `--release-yes` |
| `data-open` | Provider: checks and decrypts a package into a new owner-only file |
| `data-wipe` | Provider, after the job: overwrites and removes the plain data of that job |

## Options

| Option | Default | What it does |
|---|---|---|
| `--models FILE` | required | The models you own (below) |
| `--signature` | `t2t` | Model type to compare |
| `--network` | off | Rule for plans other peers rely on: 300 shared items and two agreeing producers, instead of 100 and one |
| `--share-yes` | off | Your yes to sharing a student that carries its teacher's terms. Only licences with the flag `distill-derivative` in `registry/unx-license-flags.json` ask for it; today that is `gemma` alone. A student of a Llama teacher needs no yes, but has a naming duty ("Built with Llama"), which `lineage` shows |
| `--demand` | every skill 1 | Share of your requests per skill, 0..1, for example `math=0.6,coding=0.3`; raises the skills you use |
| `--ledger DIR` | none (`pairs`), else required | The ledger folder. `pairs` uses it to skip pairs that were tried |
| `--believe` | own key only | Signers whose finished runs count as tried; for `claims` and `release`: requesters whose verdicts on earlier jobs count. Your own key is always believed when `--key-dir` is given |
| `--admitted` | none | Keys whose checks can confirm a result, and whose measurements confirm a benchmark score of a provider. Without it nothing is confirmed |
| `--providers` | every provider the job allows | `claims`, `release`: only these keys may get the data. **Recommended for `open` jobs**, because anybody can make keys |
| `--again` | off | `claims`, `release`: also let a machine have the job that already delivered an adapter for the same training. Otherwise it is refused (`trained_it_before`), because it could send its first adapter again |
| `--share-permille N` | falls with the record | `repeat`: 0..=1000, the share of results to repeat. Without it `1000 / (1 + accepted jobs of this provider)`, never under 50. 1000 repeats always |
| `--student`, `--teacher`, `--axis`, `--mode` | none | Narrow or change what `plan` signs |
| `--key-dir DIR` | required for signing and for the data commands | Holds `distil-ed25519.pk8`, created owner-only on first use, and the data key of `data-key`. Do not use one key on two machines: that makes a fork |
| `--axis`, `--signature` with `effect` | the plan's skill; `t2t` | The taught skill. Required for a LoRA job without a teacher (`axis_needed`); must equal the plan's skill otherwise (`other_axis`) |
| `--adapter FILE` | required for `share` | The adapter; must be the bytes the signed result names |
| `--title`, `--base-name` | required for `share` | Heading, at most 120 characters without markup signs; name of the base model |
| `--base-licence ID` | none | `share`: needed for a job without a teacher plan (`base_licence_needed`) |
| `--licence-file FILE` | none | `share`: text of the base model's licence, needed when that licence asks to keep its notices |
| `--leak-yes` | off | `share`: your second yes when nobody signed that the training data is public. **Training text can sometimes be read back out of an adapter, and a published file cannot be taken back** |
| `--no-records` | off | `share`: leaves the signed records out. They show your ledger key, the provider's key, hardware and training time, but without them nobody can check the numbers |
| `--gain-percent` | required for `answer-rows` | 2..=100. The gain in points you want to be able to show, for example 5 for 51 % to 56 % |
| `--differ-percent` | 15, 25 and 35 | The share of answers a lesson changes at all, from the gain up to 100. Unknown before a first long lesson, so three values are printed without it |
| `--power` | 80 | 80 or 90: in how many of 100 runs a true gain of that size shows |
| `--days N` | 30 | `data-key`: how long a new data key statement is valid, 1..=366. A shorter life limits what a stolen key can open |
| `--new` | off | `data-key`: replaces the data key. **Packages sealed to the old key can then never be opened again** |
| `--data FILE` | required for `data-seal`, `release` | The training data. Must have exactly the size and SHA-256 the job names. Links are refused |
| `--to STATEMENT` | required for `data-seal` | The provider's `distil-data-key.json`. Its signer must be a provider the job allows |
| `--out FILE` | required for `data-seal`, `release`, `data-open` | The package, or the plain data. Must not exist; created owner-only |
| `--release-yes` | off | `data-seal`, `release`: your yes to releasing this data to that provider. **The provider can read the data.** Without it nothing is sealed (`release_needs_yes`) |
| `--package FILE` | required for `data-open` | The package to open |
| `--max-mb N` | 4096 | `data-open`: the largest data set this machine accepts, 1..=65536 MiB. Checked before any decryption |
| `--file FILE` | required for `data-wipe` | The plain copy to remove. Only touched when its content is exactly the job's data, so do not point it at your own original |
| `--pq` | off | Adds an ML-DSA-65 signature |
| `--require-pq` | off, or `NEXUS_REQUIRE_PQ` | Refuses records without one |

An unknown option is an error, so a mistyped safety switch never passes silently.

## Model list

```json
[
  {"cid": "bafy...", "name": "Qwen2.5-Coder-1.5B", "licence": "apache-2.0", "rung": 1, "vocabulary": "qwen2.5"},
  {"cid": "bafy...", "name": "Qwen2.5-0.5B", "licence": "apache-2.0", "rung": 0, "vocabulary": "qwen2.5"}
]
```

| Key | Required | Meaning |
|---|---|---|
| `cid` | yes | The model id used in the benchmark records |
| `name` | yes | Shown; also checked against naming duties |
| `licence` | yes | Licence id. Unknown licences never teach |
| `hosted_api` | no (`false`) | A model behind a company's API. Never teaches |
| `rung` | no (`0`) | Place on the tier ladder, 0 = smallest; used for the training order |
| `vocabulary` | no | Any id; equal ids allow `logits` mode |

## Output and exit codes

JSON on stdout, one fixed code on stderr. 0 done, 1 refused or failed, 2 wrong usage.

| Code | Meaning |
|---|---|
| `nobody_is_proven_better` | No pair passes the rule; `pairs` lists what is missing |
| `licence_refused`, `licence_local_only` | The teacher's terms do not allow it, or not for sharing |
| `already_tried` | A believed signer finished this pair |
| `too_many_generations` | The chain of distilled teachers is too long |
| `gate_not_passed` | The report says `kept` but its numbers do not |
| `overlap_not_checked` | A network result needs a run with `--benchmark` |
| `different_job` | Your check used other files, models or settings |
| `bad_gain`, `bad_differ`, `bad_power`, `too_many_rows` | `answer-rows`: a value outside its range, or a gain so small that it needs more than a million rows |
| `result_unknown`, `not_a_result`, `not_your_job`, `no_verdict`, `not_accepted` | `repeat`, `share`: the content id is not a result in this ledger, somebody else ordered the job, or you have not accepted the adapter |
| `already_repeated`, `repeat_is_open`, `not_compared_yet` | `repeat`: this result was compared already; a second job is waiting for a claim or a result; the second adapter is there and `nexus-runtime lora-compare` comes next |
| `job_stays_here`, `no_other_provider` | `repeat`: a job for this machine only, or no other machine is named in it |
| `repeat_disagrees` | `share`: a second machine got another adapter. A third one has to agree first |
| `leak_needs_yes`, `licence_...`, `licence_file_needed`, `title_needs_llama`, `other_base`, `out_exists` | `share`: say `--leak-yes`; the terms do not allow sharing; give the licence text; start the title with "Llama"; the adapter belongs to another base; choose a new folder |
| `taught_axis_not_measured`, `other_axis_not_measured` | `effect`: no benchmark of that skill was run on both sides with the same questions and settings; at least one other skill has to be measured too |
| `evidence_missing`, `evidence_says_otherwise` | `audit`: a cited run is not among the files, or the runs give other numbers |
| `no_claim_holds` | `release`: no claim passes; `claims` shows the reason for each: `claim_not_live`, `not_named`, `trained_it_before`, `provider_not_admitted`, `no_data_key`, `other_data_key`, `data_key_expired`, or a code of the benchmark proof |
| `release_needs_yes`, `data_may_not_leave`, `not_named`, `not_for_this_key`, `bad_package`, `data_differs`, ... | Data hand-over; the full list with fixes is in [lora-data-handover](../features/lora-data-handover.md#7-troubleshooting) |

## Example

```bash
nexus-distil pairs scores/ --models models.json
nexus-distil plan  scores/ --models models.json --ledger ledger --key-dir keys     # prints plan_cid
nexus-runtime distil --student small.gguf --teacher big.gguf --train rows.jsonl --heldout held.jsonl \
  --benchmark items.jsonl --out small.nxu --report run.json
nexus-distil result --plan bafk... --run run.json --ledger ledger --key-dir keys
nexus-distil show --ledger ledger

# Before a long lesson: how many held-out questions show a gain of 5 points in four of five runs?
nexus-distil answer-rows --gain-percent 5                       # 469, 783, 1097 rows when 15, 25, 35 % of answers change
nexus-distil answer-rows --gain-percent 5 --differ-percent 30   # 940
```

## Data hand-over

For a LoRA job that another machine trains (plan row LTS-2; how it works and its limits:
[lora-data-handover](../features/lora-data-handover.md)).

```bash
# Provider, once: make the data key and give the printed statement file to requesters.
nexus-distil data-key --key-dir keys
# Requester: sign the job, then seal its data for that provider.
nexus-distil job job-spec.json --ledger ledger --key-dir keys                  # prints job_cid
nexus-distil data-seal ledger/<job_cid>.json --data train.jsonl --to provider/distil-data-key.json \
  --out train.nxl --key-dir keys --release-yes
# Provider: open, train, remove the copy.
nexus-distil data-open <job_cid>.json --package train.nxl --out work/train.jsonl --key-dir keys
nexus-distil data-wipe <job_cid>.json --file work/train.jsonl
# Provider, advanced: a hybrid-signed statement that is valid for one week, replacing the old key.
nexus-distil data-key --key-dir keys --new --days 7 --pq
```

| Command | Prints (JSON) |
|---|---|
| `data-key` | `data_key` (content id of the statement), `signer` (this machine's signing key), `statement` (path), `created`, `expires_at`, `valid_now` |
| `data-seal` | `job_cid`, `from`, `to`, `data_key`, `bytes`, `sha256`, `package`, and a `warning` that the provider can read the data |
| `data-open` | `job_cid`, `from`, `to`, `data_key`, `bytes`, `sha256`, `data` (path) |
| `data-wipe` | `removed_bytes` and a `note` that an overwrite is best effort |

Files in `--key-dir`: `distil-data-key.bin` (private, owner-only, never printed) and `distil-data-key.json` (public). No
output ever contains key bytes or data.

Security of the switches: `--release-yes` is the only way data leaves the machine, and it must be typed for each package.
`--new` destroys the ability to open older packages; that is its purpose. `--max-mb` protects the provider's disk; raise it
only for jobs you mean to take. `data-wipe` is best effort (see the feature page) and proves nothing to the requester.

## Choosing a provider

For a job that providers of the [training service](../features/lora-training-service.md) claimed. `release` replaces
`data-seal`: it seals to the provider the rules choose, not to one you name by hand.

```bash
nexus-distil claims ledger/<job_cid>.json from-a from-b --ledger ledger --key-dir keys
nexus-distil release ledger/<job_cid>.json from-a from-b --data train.jsonl --out <job_cid>.nxl \
  --ledger ledger --key-dir keys --release-yes
# Only these two machines, and count the verdicts of a second requester as well
nexus-distil claims ledger/<job_cid>.json offers/ --ledger ledger --key-dir keys --providers <hex>,<hex> --believe <hex>
```

Give the folder that a provider made for the job (`outbox/<job_cid>`, the one with `claim.json`), a copy of its whole outbox, or
a folder with one such folder per offer. A name that does not exist is an error that says which.

`claims` prints `pick` (`claim_cid`, `provider`, `standing` with `accepted`, `rejected` and `disputed`, `others`: how many more claims
hold), `none_because` and `refused` (`claim_cid`, `provider`, `reason`). `release` prints the fields of `data-seal`, plus
`pick` and `refused`. It fails with `no_claim_holds` when nobody may have the data.

## Repeating a job

After `lora-accept` accepted an adapter, you may let another machine do the same training and compare. Why, and what the
comparison can see: [feature page](../features/lora-training-service.md#repeating-a-job).

```bash
nexus-distil repeat <result_cid> --ledger ledger --key-dir keys                # {"drawn": true, "job_cid": "bafk..."}
#   treat ledger/<job_cid>.json as any job: claims, release, lora-accept; the first machine is left out by itself
nexus-runtime lora-compare --first <result_cid> --first-adapter accepted.nxu --second <second result_cid> \
  --second-adapter second.nxu --ledger ledger --key-dir keys
nexus-distil repeat <result_cid> --ledger ledger --key-dir keys --share-permille 1000      # always, no draw
```

Output: `provider`, `share_permille`, `drawn`, and `job_cid`, which is null when the draw says no. The draw is your
signature over the result's content id: the provider cannot know it beforehand, and asking twice gives the same answer. The
second job costs what the first one cost.

## Before and after

Lower loss is not yet a better model. `effect` answers with public benchmarks, on the skill that was taught and on at least
one other.

1. Run benchmarks on the plain model with [`scripts/bench/nbs_adapters.py run`](nbs-adapters.md), with its content id as
   `--model-cid`.
2. Switch the adapter on (`nexus-runtime generations add MODEL small.nxu --enable`) and run the same benchmarks with the
   same `--limit` and `--seed`, **with the adapter's content id as `--model-cid`**. So the runs with the adapter can never
   raise the score of the plain model.
3. Sign all results and compare:

```bash
nexus-distil effect scores/ --result <result_cid> --ledger ledger --key-dir keys
nexus-distil audit scores/ --effect <effect_cid> --ledger ledger                    # anybody can recompute it
```

Each skill gets `items`, `wins` (questions that score higher with the adapter), `losses`, `gain_micro` and one word:
`better`, `worse` or `no_clear_difference`, by the rule that chooses a teacher (at least 100 questions, 6 decided
differently, 2 points, Wilson 95 % bound). `improved` is true only when the taught skill is better and no other one is
worse. The words follow from the counts; a record that claims more is not valid. With 100 questions only large changes show:
[how many](#how-many-answers-to-check).

## Sharing an adapter

```bash
nexus-distil share <result_cid> --adapter accepted.nxu --title "Unit conversions" \
  --base-name Qwen/Qwen2.5-0.5B-Instruct --base-licence apache-2.0 --licence-file LICENSE \
  --out to-share --ledger ledger --key-dir keys
nexus-share pack to-share --kind lora ...          # the whole command is in "pack_command"; publishing is one more step
```

The new folder holds `adapter.nxu`, a `README.md` made from the signed numbers, `LICENSE`, and in `evidence/` the signed
plan, result and verdict or checks. The job record stays at home: it names the machines and holds the hash of the data, by
which a guess at the data could be confirmed. Only the key that ordered the job, or ran the lesson, can prepare its adapter.
When the records do not say that the data was public, the command prints the warning and stops until you add `--leak-yes`.
Your own checks and disagreements of others are in the README as well, and so is the newest `effect` record.

## How many answers to check

A lesson is called `better` by the rule that chooses a teacher: the same questions before and after, only changed answers
count, at least 6 of them, at least 100 questions, a gain of at least 2 points, and clearly more gained than lost answers
(Wilson 95 % bound). `answer-rows` turns that around: `N = ((1.96 √d + z √(d - g²)) / g)²` rows for a gain `g` when a
share `d` of the answers changes, with `z` 0.8416 for 80 runs of 100 and 1.2816 for 90, and never fewer than 100 rows.
A simulation of the rule is part of the crate's tests: at 783 rows about four lessons of five with a true gain of 5 points
are called better, at 100 rows fewer than two. Fix the number **before** the lesson
and pass it as `--check-answers`; choosing it afterwards makes any result look decided.
