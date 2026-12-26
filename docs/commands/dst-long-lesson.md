# `scripts/real/dst_long_lesson.py`

> Feature: [autonomous-distillation](../features/autonomous-distillation.md). Runs
> [`nexus-runtime distil`](distil.md) on rows from [`dst_rows_gsm8k.py`](dst-rows-gsm8k.md). Security: CWE-494 (model
> files checked against SHA-256 pins before training), CWE-78 (fixed argument list, no shell), CWE-73 (writes only into a
> new folder), CWE-522 (the throwaway signing keys are removed), CWE-20 (ranges).

One long lesson with real models, judged by a rule that is fixed **before** it starts: does the student answer more
held-out questions right afterwards, by more than chance explains? The number of questions and the meaning of "pass" are
command-line values, so they cannot be chosen after the result is known. Works the same on Linux and Windows. Runs as an
ordinary user, on the CPU, without network. Python 3.10 or newer, standard library only.

```text
python3 -I scripts/real/dst_long_lesson.py --runtime BIN --student FILE --teacher FILE --rows DIR --items FILE --out DIR
        --steps N --check-answers N [--lr X] [--text reference|teacher|student] [--need better|kept]
        [--student-sha256 HEX] [--teacher-sha256 HEX] [--continue]
```

| Flag | Default | Allowed | What it does |
|---|---|---|---|
| `--runtime` | required | a file | The built `nexus-runtime` program |
| `--student`, `--teacher` | required | `.nexus`, GGUF | The model that learns and the model that teaches. **This script does not choose the teacher and does not know licences**: take a pair that [`nexus-distil pairs`](nexus-distil.md) proved |
| `--rows` | required | a folder | Holds `train.jsonl` and `heldout.jsonl` |
| `--items` | required | JSONL | Benchmark items. Training rows that repeat one are removed by the job |
| `--out` | required | a folder that does not exist | Receives `rule.json` before anything runs, then `adapter.nxu` (only when kept), `run.json` and `summary.json`. An existing folder is refused without `--continue`, so no earlier run is overwritten |
| `--steps` | required | 1..=100,000 | Optimiser steps |
| `--check-answers` | required | 0..=2,000 | Held-out questions the student answers before and after. **Fix it before the run** with `nexus-distil answer-rows` |
| `--lr` | 0.0002 | above 0, up to 0.01 | Learning rate. Lower it when a lesson ends with `norm_too_large` |
| `--text` | `reference` | `reference`, `teacher`, `student` | `reference`: the rows' own answers with the teacher's word probabilities (both models need the same vocabulary). `teacher`: the teacher writes the answers, many times slower. `student`: the student writes them and the teacher's word probabilities correct it (same vocabulary) |
| `--need` | `better` | `better`, `kept` | The pass rule, below |
| `--student-sha256`, `--teacher-sha256` | none | 64 hex digits | Expected SHA-256 of the model files. Another file ends the run before any training |
| `--continue` | off | with an unfinished `--out` | Goes on after a restart. Give every other option as before |

## The pass rule

| `--need` | Passes when |
|---|---|
| `better` | The job kept the adapter **and** its answers are proven better: at least 100 checked questions, at least 6 answers changed, at least 2 points gained, and the gained answers are clearly more than the lost ones (Wilson 95 % bound). This is the rule that chooses a teacher, applied to the student before and after |
| `kept` | The job kept the adapter: the held-out loss fell by at least 1 %, the adapter passed this node's verifier and the answers did not get clearly worse |

`--need better` with fewer than 100 questions is refused at once (`too_few_answers_to_prove_better`), because it could
never pass.

## After a restart

Give the same command again with `--continue` added. Lessons, held-out losses and answers that were finished are read back,
and at most 25 training steps are repeated. The result is the same as without the cut
([how](distil.md#going-on-after-a-restart)).

`rule.json` holds every setting and the pass rule from before the first start. Other values are refused
(`not_the_same_rule`), so the rule cannot change after part of the result is known. A run that has a `summary.json` is
finished and never continues (`already_finished`). `<out>/checkpoint` holds training text; the script removes it once the
summary is written.

**How many questions.** `nexus-distil answer-rows --gain-percent G` prints the number that shows a gain of G points in
four of five runs. It depends on how many answers a lesson changes at all, which is not known before the first long
lesson; the command prints the number for 15, 25 and 35 %. A run that ends `no_clear_difference` with fewer questions than
that says nothing about smaller gains.

## Output and exit codes

`summary.json` and the same text on stdout: `pass`, `need`, `kept`, `reason`, `answers` (`n`, `before`, `after`, `wins`,
`losses`), `answers_verdict`, `loss_before`, `loss_after`, `largest_change` (largest relative change of a weight matrix;
the verifier's cap is 0.05), `mode`, the settings, the row counts and digests, minutes for the teacher, the training and
the whole run, `hardware`, `minutes_before_the_last_cut` (0 for a run in one piece), and the model digests when pins were given. The last line is `PASS: dst_long_lesson` or
`NOT PASSED: dst_long_lesson`.

| Exit code | Meaning |
|---|---|
| 0 | The pass rule holds |
| 1 | The lesson ran and the rule does not hold. This is a result, not an error: `summary.json` says why |
| 2 | Wrong usage, a missing or wrong file, or the job itself failed. Codes on stderr: `bad_steps`, `bad_check_answers`, `bad_lr`, `bad_sha256`, `too_few_answers_to_prove_better`, `input_missing`, `model_unreadable`, `model_is_not_the_pinned_file`, `out_exists_or_cannot_be_made`, `nothing_to_continue`, `not_the_same_rule`, `already_finished`, `the_job_failed`, `report_unreadable` |

The adapter is signed with keys that are made for this run inside `--out` (Ed25519 and ML-DSA-65) and removed when the
job ends. Checking the adapter needs only the public halves, which the adapter carries. No key, path or row text is
printed.

## Examples

```bash
# How many questions show a gain of 5 points?
nexus-distil answer-rows --gain-percent 5

# A short trial that only asks whether the adapter is kept and how large it grew.
python3 -I scripts/real/dst_long_lesson.py --runtime target/release/nexus-runtime \
  --student models/qwen2.5-0.5b-instruct-q4_k_m.gguf --teacher models/qwen2.5-1.5b-instruct-q4_k_m.gguf \
  --rows rows --items gsm8k/items.jsonl --out trial --steps 300 --check-answers 0 --need kept

# The long lesson (PC check DST-PC-1) with everything fixed beforehand and both model files pinned. Its rows come from
# dst_rows_gsm8k.py --heldout 1100 --train 3000 (heldout.jsonl sha256 b8090aeff860e039d608afcd6ff37d2eebd3b27cb3242148f6c54b62354201b7,
# train.jsonl sha256 025a62039505cc35df409d5dad89a77f122fdbd134b5ec5e3ca8cd8ee5b4f419).
python3 -I scripts/real/dst_long_lesson.py --runtime target/release/nexus-runtime \
  --student models/qwen2.5-0.5b-instruct-q4_k_m.gguf --teacher models/qwen2.5-1.5b-instruct-q4_k_m.gguf \
  --student-sha256 74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db \
  --teacher-sha256 6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e \
  --rows rows --items gsm8k/items.jsonl --out lesson --steps 1000 --lr 0.00005 --check-answers 1000
```

## Troubleshooting

| You see | Do |
|---|---|
| `reason` is `norm_too_large` | The adapter would change a weight matrix by more than 5 %. `largest_change` says by how much; lower `--lr` or `--steps` in that proportion |
| `reason` is `loss_gain_too_small` | More steps or rows, or another teacher |
| `answers_verdict` is `no_clear_difference` | The lesson neither helped nor hurt by more than chance explains on this many questions. Kept all the same, not proven better |
| `the_job_failed` | `nexus-runtime distil` wrote its own code on stderr just above; see [its page](distil.md#troubleshooting) |
