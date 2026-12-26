# `nexus-runtime merge-probe`

**Purpose.** Checks a model that the database built from other models (`nxdb lineage merge` or `nxdb lineage grow`,
nexus-database) before anybody uses it: how well it predicts held-out text compared with every source it was built
from, and whether it stops instead of repeating itself. The numbers are written into the model's own lineage as
score evidence (`NXDB-73`) and printed as JSON. Plan row `NXDB-96`. Background:
[`docs/features/direct-model-loading.md`](../features/direct-model-loading.md).

A merge can look fine and be broken: the parts fit together, the file loads, and the model then predicts worse than
the model it came from, or never stops. This command sees both in seconds, before a benchmark run of 40 problems
takes an hour.

**Synopsis.**

```
nexus-runtime merge-probe --composed DIR --source DIR [--source DIR]... --held-out FILE.json
                          [--max-stop-tokens N] [--distillation-id ID]
```

**Privileges.** Any ordinary user, with read access to the model folders and write access to the composed folder (the
evidence is appended beside its lineage). Never run it as root or Administrator: it reads model files, which are
untrusted input, and writes only inside the folder it was given.

## Options

| Option | Type, default | What it does | Security note |
|---|---|---|---|
| `--composed` | folder, required | The model the database built: the folder that holds `lineage.nxdbp`. The evidence is written here. | Every partition is read with its SHA-256 checked (`verify_digest`), so a changed weight is refused rather than measured (NIST SI-7). |
| `--source` | folder, repeatable, at least one | A source model folder, in the order the lineage names its sources. Each is measured on the same text. | Read-only; a source is never written to. |
| `--held-out` | path to JSON, required | `{"held_out": [[1,2,3], ...], "stop_prompt": [1,2]}`: token ids of text the model has not seen, and the prompt for the stop check. At most 16 MiB. | Read under a size cap and parsed with unknown fields refused (CWE-400, CWE-20). |
| `--max-stop-tokens` | integer, 64 | How many tokens greedy decoding may produce from `stop_prompt` before the model counts as not stopping. | Bounds the work of one run, so a model that never stops cannot hold the command for ever (CWE-400, CWE-835). |
| `--distillation-id` | word, optional | NXDB-78: the content id of the distillation record (`nexus-distil` `Entry.cid`) whose training made this model. It is written into every evidence record of the run, so an auditor can walk from the model to the signed record of the data and the gate that kept it. Left out, the records carry no id. | Allow-listed before it is written: 1 to 128 characters of `[A-Za-z0-9:._-]`, so nothing can smuggle a newline or a control character into the evidence file that other programs read (CWE-20, CWE-117). The command does not check that the record exists; it records what the caller says. |

Token ids, not text: the ids must be the ones of the composed model's own tokenizer, so that output and sources are
asked exactly the same thing.

## Output

JSON on standard output: `output` and one entry per source in `sources`, each with `mean_heldout_loss` (nats per
token, lower is better), `heldout_tokens`, `loss_health_score` (a whole number 0 to 1000, `round(1000 *
exp(-loss))`, so the database compares only comparable numbers), `stopped_cleanly`, `repeated_loop` and
`stop_generated_tokens`; `comparison` as the database compares the stored evidence; and `passed`.

**Exit codes.** `0` the probe passed. `4` the composed model scored below its best source or fell into a repeat loop:
the evidence is written all the same, so the run can be read later. Other non-zero codes are errors (a missing
folder, an unreadable held-out file, a model that does not load).

## Examples

Basic, one source:

```sh
nexus-runtime merge-probe --composed ~/models/merged.nxdbm --source ~/models/base.nxdbm \
    --held-out ~/held-out/wiki-2k.json
```

Two sources, with a longer stop check:

```sh
nexus-runtime merge-probe --composed ~/models/merged.nxdbm \
    --source ~/models/base.nxdbm --source ~/models/instruct.nxdbm \
    --held-out ~/held-out/wiki-2k.json --max-stop-tokens 128

Naming the distillation the model came from (NXDB-78), so the evidence says where its training data was recorded:

```bash
nexus-runtime merge-probe --composed ~/models/grown \
    --source ~/models/base --held-out ~/held-out/wiki-2k.json \
    --distillation-id bafkrei...  # the Entry.cid of the nexus-distil record
```
```

In a script, so that a bad merge stops the pipeline:

```sh
set -euo pipefail
if ! nexus-runtime merge-probe --composed "$OUT" --source "$SRC" --held-out "$HELD" > probe.json; then
    echo "merge refused by the probe" >&2
    exit 1
fi
```

## Held-out file

```json
{
  "held_out": [[1, 2, 3, 4], [5, 6, 7, 8]],
  "stop_prompt": [1, 2, 3]
}
```

Both keys are required, both lists must hold at least one entry, and no other key is allowed. Use text the model has
not been trained or merged on: text it has seen makes every model look good.

## Troubleshooting

`--distillation-id must be 1..=128 of [A-Za-z0-9:._-]`: the id was empty, too long, or held a character that may not
go into the evidence file. Pass the record's content id as `nexus-distil` prints it.

| Message | Why | What to do |
|---|---|---|
| `held-out file is larger than 16777216 bytes` | the file is over the cap | cut the text down; a few thousand tokens are enough for the comparison |
| `held-out file needs at least one held_out sequence and a stop_prompt` | a key is empty | fill both |
| `give at least one --source` | no source was named | give `--source` once per source of the merge |
| `NXDB-96 attach_evidence failed: ...` | the composed folder holds no lineage, or it cannot be written | run it on the folder the database built, with write access |
| exit code `4` | the model is worse than its best source, or it repeats itself | do not use the merge; read `probe.json` for which source it fell behind |
