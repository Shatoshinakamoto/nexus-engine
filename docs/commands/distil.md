# `nexus-runtime distil`

> Feature: [autonomous-distillation](../features/autonomous-distillation.md). Choosing the pair and keeping the records:
> [nexus-distil](nexus-distil.md). Security: CWE-20 / CWE-400 (limits before any weight is read), CWE-345 (overlap and
> held-out checks), CWE-59 (links refused, nothing overwritten), NIST SI-7 (signed, self-verified update).

One model teaches another. The teacher prepares lessons, the student trains a LoRA adapter on them, and a signed `.nxu`
is written only when the student got better on rows it never saw. Runs as an ordinary user, on the CPU, without network.

```text
nexus-runtime distil --student FILE --teacher FILE --train ROWS.jsonl --heldout ROWS.jsonl --out ADAPTER.nxu --report RUN.json
                     [--benchmark ITEMS.jsonl] [--mode auto|logits|answers] [--text teacher|reference|student] [--steps N] [--batch N]
                     [--rank N] [--alpha A] [--lr LR] [--seed N] [--top-k N] [--max-seq N] [--max-new N] [--check-answers N]
                     [--key FILE] [--lifetime-hours H] [--max-resident-mb MB] [--checkpoint DIR]
```

## Flags

| Flag | Default | Allowed | What it does |
|---|---|---|---|
| `--student` | required | `.nexus`, GGUF | The model that learns. Never changed; the result is an adapter |
| `--teacher` | required | `.nexus`, GGUF | The model that teaches. **Check its licence with `nexus-distil pairs` first**; this command does not know licences |
| `--train` | required | JSONL, 16 MiB, 10,000 rows | `{"prompt", "answer"?}`. With an `answer`, a teacher answer that disagrees is left out |
| `--heldout` | required | JSONL, 2,000 rows | `{"prompt", "answer"}`. Decides whether the adapter is kept. Must be another file |
| `--benchmark` | none | JSONL, 256 MiB | Benchmark items. Training rows that repeat one are removed; held-out rows that repeat one stop the run. Without it the result cannot be recorded for a network plan |
| `--out` | required | new file | The signed adapter |
| `--report` | required | new file | Run report, the input of `nexus-distil result` |
| `--mode` | `auto` | `auto`, `logits`, `answers` | See below. `auto` takes `logits` when both models share a vocabulary |
| `--text` | `teacher` | `teacher`, `reference`, `student` | Whose text is learned. `student`: the student writes the answer itself and learns the teacher's word probabilities on it, `logits` only. `reference` uses the rows' own answers with the teacher's word probabilities: much faster, `logits` only. **The student also learns the rows' wording**: with short answers it got worse in a benchmark ([numbers](../features/autonomous-distillation.md#measured)) |
| `--steps` | 100 | 1..=100,000 | Optimiser steps |
| `--batch` | 1 | 1..=64 | Rows per step in `answers` mode; `logits` takes one |
| `--rank`, `--alpha` | 8, 16 | 1..=64, up to 1024 | LoRA size and scale |
| `--lr` | 0.0002 | 1e-9..=1 | AdamW learning rate |
| `--seed` | 1 | any | Adapter initialisation |
| `--top-k` | 64 | 1..=1024 | Teacher probabilities kept per position |
| `--max-seq` | 512 | 2..=1024 | Longest lesson in tokens; longer rows are skipped and counted |
| `--max-new` | 384 | 1..=1024 | Longest answer of teacher and student; unfinished answers are dropped |
| `--check-answers` | 100 | 0..=2,000 | Held-out rows the student answers without and with the adapter, the same rows both times. The adapter is dropped when it lost clearly more answers than it gained. **0 keeps an adapter by its loss alone, which can make answers worse** ([measured](../features/autonomous-distillation.md#measured)). [How many](nexus-distil.md#how-many-answers-to-check) |
| `--key` | as `train-lora` | PKCS#8 Ed25519 | Signs the adapter |
| `--lifetime-hours` | 168 | 1..=720 | Validity of the adapter |
| `--max-resident-mb` | 3/4 of free memory | MiB | Refuses before the teacher starts when the student's weights would not fit |
| `--checkpoint` | none | a new folder, or one of the same job | Keeps finished work there, so a run that was cut off goes on when the same command is given again ([below](#going-on-after-a-restart)). **The folder holds training text in the clear**; it is made private to the user and is not removed by this command |

## Modes

| Mode | Needs | The student learns |
|---|---|---|
| `logits` | the same vocabulary | the teacher's `top-k` next-word probabilities at every answer position |
| `answers` | nothing | the teacher's written answers |

## What happens

1. Limits, files and links are checked. Rows that repeat a benchmark item or a held-out prompt are removed.
2. The teacher prepares one lesson per step in file order, then its memory is freed.
3. The held-out loss is measured, the student trains, and it is measured again. A loss that did not fall by at least
   1 % ends the lesson (`loss_gain_too_small`). With `--text reference` it is the loss on the rows' own answers. With the
   other two it is measured like the lessons: the teacher (or the student) writes the text for the first 50 held-out rows,
   and in `logits` mode the loss is the distance to the teacher's word probabilities.
4. The adapter is signed and checked by this node's own verifier. One that changes a weight matrix by more than 5 % ends
   the lesson (`norm_too_large`); `largest_change` says by how much.
5. The student answers the same held-out rows without and with the adapter (`--check-answers`). Only answers that
   changed count. The adapter is dropped when the lost answers are clearly more than the gained ones (Wilson 95 % bound,
   `answers_got_worse`). One answer more or less never decides. The rows are asked in at most five blocks of at least 20;
   when a block shows clear harm, the rest is not asked.
6. A kept adapter is written. A dropped one is only reported.

The cheap checks come first: a lesson that fails the loss or the size check costs no answer round.

## Going on after a restart

With `--checkpoint DIR` the same command continues where the last one stopped, after a power cut, a restart or a kill. The
result is the same, bit for bit, as from a run without a stop on the same machine and program. Shown with real models on
2027-01-02: a lesson killed three times and one that ran through ended with the same adapter body
([run](../../HistoryTest/runs/2027-01-02_130500Z_distil_2ba04ca/RUN.md)); the files differ only in the signing key.

| Kept in the folder | When | Lost by a cut |
|---|---|---|
| Lessons, text for held-out rows, held-out losses, the student's answers | after each one | the one in progress |
| Weights, both optimiser averages, the step | every 25 steps, in two files in turn | at most 25 steps |

The data order is fixed by the step, and training uses no other random numbers after the start, so both need no file.

- **SECURITY:** the folder starts with a SHA-256 over the program version, the settings and the digests of both models and
  all row files. Another job is refused (`belongs to another job`), so old work never ends up in a new result (CWE-345).
- Every part has a length and a SHA-256. A half-written last part is cut away and done again; a damaged training file
  counts as missing and the other one is used (CWE-354). The digests find damage, not a forger: whoever can write in the
  folder could also change the models or the program.
- A lock file lets one run use the folder at a time.
- Delete the folder when the run is done.

An answer is right when its last number equals the last number in the reference's last line, or, without a number, when it
contains that line. Do not use `answer` for tasks this rule cannot judge.

## Output

One JSON line: `run` (also written to `--report`), `update_id`, `answers_dropped`, `too_long`, `refused`, `first_loss`, `last_loss`,
`teacher_seconds`, `train_seconds`, `earlier_seconds`, `answers_verdict`, `largest_change`. Fields of `run`:
[distil-record-formats](../files/distil-record-formats.md).

| Field | Meaning |
|---|---|
| `refused` | Rows left out because the content check refused the question or the text to learn ([details](../features/child-safety-broad-screen.md)). The student never learns from them |
| `answers_verdict` | `better`: proven by the rule that chooses a teacher (at least 100 rows, 6 changed answers, 2 points, Wilson 95 % bound). `worse`: clearly more lost than gained, the adapter is dropped. `no_clear_difference`: neither. Absent with `--check-answers 0` |
| `earlier_seconds` | Seconds spent by earlier starts of the same run (`--checkpoint`), up to their last finished part. Included in `run.wall_ms`; `teacher_seconds` and `train_seconds` count only the last start |
| `largest_change` | Largest share by which the adapter changes one weight matrix; the verifier allows 0.05. Absent when the loss check ended the lesson |

`answers.n` in `run` is the number of rows that were asked; it is smaller than `--check-answers` when the check ended early or the
held-out file has fewer rows.

**Kept is not proven better.** A kept adapter passed the loss and the size check and did not answer clearly worse. Only
`answers_verdict: better` says its answers improved.

`reason` is `kept`, `loss_gain_too_small`, `answers_got_worse`, or a verifier code such as `norm_too_large` (lower `--lr`
or `--steps`).

Exit codes: 0 finished (kept **or** dropped), 1 refused or failed, 2 wrong usage.

## Examples

```bash
# A quick trial of the settings: a few steps, loss only. Do not use an adapter that was kept this way.
nexus-runtime distil --student small.gguf --teacher big.gguf --train rows.jsonl --heldout held.jsonl \
  --steps 20 --check-answers 0 --out small-math.nxu --report run.json

# Full: the teacher writes the answers, 200 of the student's answers are checked, benchmark overlap is removed.
nexus-runtime distil --student small.gguf --teacher big.gguf --train rows.jsonl --heldout held.jsonl \
  --benchmark items.jsonl --check-answers 200 --steps 300 --out small-math.nxu --report run.json

# A long run that survives a restart: give the same command again to go on.
nexus-runtime distil --student small.gguf --teacher big.gguf --train rows.jsonl --heldout held.jsonl \
  --steps 1000 --checkpoint ck --out small-math.nxu --report run.json

# Use the result.
nexus-runtime run small.gguf --chat --prompt "What is 17 * 23?" --adapter small-math.nxu
```

## Troubleshooting

| Message | Do |
|---|---|
| `logits mode needs two models with the same vocabulary` | Use `--mode answers` |
| `the held-out rows repeat benchmark items` | Pick other held-out rows; judging on the test would inflate the later score |
| `the teacher prepared no usable row` | Raise `--max-new` or `--max-seq`, or the teacher is wrong on every row |
| `training this student needs about N MiB` | Close programs, or use a smaller student |
| `disk-floor: the output drive reached its free-space floor (…)` | The numbers say what is free and what is needed. Free space, or write to another drive. It is checked before the first lesson and again when the adapter is written; with `--checkpoint` a run that ends there goes on from its saved work |
