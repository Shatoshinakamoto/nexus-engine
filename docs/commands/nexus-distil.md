# `nexus-distil`

> Feature: [autonomous-distillation](../features/autonomous-distillation.md). Records:
> [distil-record-formats](../files/distil-record-formats.md). Training: [`nexus-runtime distil`](distil.md). Security: CWE-347
> (signatures), CWE-345 (chains, gate), CWE-400 (caps), CWE-732 (owner-only key), NIST AU-10.

Lists which model should teach which, signs the plan, records what training did, and keeps a ledger that any machine can
merge and check. Runs as an ordinary user and makes no network connections.

```text
nexus-distil pairs RESULT... --models FILE [--signature t2t] [--network] [--share-yes] [--demand AXIS=SHARE,...]
                   [--ledger DIR] [--believe HEX,...] [--require-pq]
nexus-distil plan RESULT... --models FILE --ledger DIR --key-dir DIR [--student CID] [--teacher CID] [--axis AXIS]
                   [--mode logits|answers] [options of pairs] [--pq]
nexus-distil pilot RUN...
nexus-distil result --plan CID --run FILE --ledger DIR --key-dir DIR [--pq]
nexus-distil check --result CID --run FILE --ledger DIR --key-dir DIR [--pq]
nexus-distil audit RESULT... --plan CID --ledger DIR [--share-yes] [--require-pq]
nexus-distil job SPEC --ledger DIR --key-dir DIR [--pq]
nexus-distil show --ledger DIR [--admitted HEX,...] [--require-pq]
nexus-distil lineage CID --ledger DIR [--require-pq]
nexus-distil import RECORD... --ledger DIR [--require-pq]
nexus-distil export --ledger DIR --out-dir DIR [--require-pq]
nexus-distil overlap --items FILE --prompts FILE
nexus-distil answer-rows --gain-percent POINTS
```

`RESULT` is a signed `nexus-bench` result file or a folder of them. `RUN` is the `--report` of `nexus-runtime distil`.

## Commands

| Command | What it does |
|---|---|
| `pairs` | All proven pairs in the order they are worth training, the teachers to try in a pilot, and every undecided pair with the benchmark runs that are missing |
| `plan` | Signs a plan for the first pair that passes the filters |
| `pilot` | Compares the reports of short trial runs and names the teacher that helped most |
| `result` | Signs the report of a finished run for a plan, kept or dropped |
| `check` | Signs your own measurement of somebody else's result; the job must be the same in every setting |
| `audit` | Recomputes a plan from the benchmark records it cites |
| `job` | Signs a LoRA training request ([fields](../files/distil-record-formats.md#nexus-lora-job-v1-a-request-for-lora-training)) |
| `show` | Signers, their chains, and all counted records with their confirmation |
| `lineage` | Who taught this model, back to the first teacher, with the licence duties |
| `import`, `export` | Exchange records with other machines as files; the order does not matter |
| `overlap` | Finds training prompts that repeat benchmark items (exit 1, line numbers) |
| `answer-rows` | How many held-out questions a lesson's answer check needs before a gain of `--gain-percent` points shows. Reads no file and signs nothing |

## Options

| Option | Default | What it does |
|---|---|---|
| `--models FILE` | required | The models you own (below) |
| `--signature` | `t2t` | Model type to compare |
| `--network` | off | Rule for plans other peers rely on: 300 shared items and two agreeing producers, instead of 100 and one |
| `--share-yes` | off | Your yes to sharing a student that carries its teacher's terms. Only licences with the flag `distill-derivative` in `registry/unx-license-flags.json` ask for it; today that is `gemma` alone. A student of a Llama teacher needs no yes, but has a naming duty ("Built with Llama"), which `lineage` shows |
| `--demand` | every skill 1 | Share of your requests per skill, 0..1, for example `math=0.6,coding=0.3`; raises the skills you use |
| `--ledger DIR` | none (`pairs`), else required | The ledger folder. `pairs` uses it to skip pairs that were tried |
| `--believe` | own key only | Signers whose finished runs count as tried |
| `--admitted` | none | Keys whose checks can confirm a result. Without it nothing is confirmed |
| `--student`, `--teacher`, `--axis`, `--mode` | none | Narrow or change what `plan` signs |
| `--key-dir DIR` | required for signing | Holds `distil-ed25519.pk8`, created owner-only on first use. Do not use one key on two machines: that makes a fork |
| `--gain-percent` | required for `answer-rows` | 2..=100. The gain in points you want to be able to show, for example 5 for 51 % to 56 % |
| `--differ-percent` | 15, 25 and 35 | The share of answers a lesson changes at all, from the gain up to 100. Unknown before a first long lesson, so three values are printed without it |
| `--power` | 80 | 80 or 90: in how many of 100 runs a true gain of that size shows |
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

## How many answers to check

A lesson is called `better` by the rule that chooses a teacher: the same questions before and after, only changed answers
count, at least 6 of them, at least 100 questions, a gain of at least 2 points, and clearly more gained than lost answers
(Wilson 95 % bound). `answer-rows` turns that around: `N = ((1.96 √d + z √(d - g²)) / g)²` rows for a gain `g` when a
share `d` of the answers changes, with `z` 0.8416 for 80 runs of 100 and 1.2816 for 90, and never fewer than 100 rows.
A simulation of the rule is part of the crate's tests: at 783 rows about four lessons of five with a true gain of 5 points
are called better, at 100 rows fewer than two. Fix the number **before** the lesson
and pass it as `--check-answers`; choosing it afterwards makes any result look decided.
