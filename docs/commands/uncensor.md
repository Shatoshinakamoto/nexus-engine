# `nexus-runtime uncensor`

**Purpose.** Makes a new, uncensored (abliterated) variant of a local model and measures refusals and quality before and
after. The original is only read. Feature page: [`uncensored-variants.md`](../features/uncensored-variants.md).

**Synopsis.**

```
nexus-runtime uncensor MODEL [--models-dir DIR] [--out-dir DIR] [--name NAME]
                       [--format same|gguf|safetensors|nexus|nxm|dbrt]
                       [--prompts FILE] [--max-kl X] [--dry-run] [--json]
```

`nexus-runtime abliterate` is the same command.

**Privileges.** An ordinary user with read access to the model and write access to the output folder. Never run it as root
or Administrator: it needs no privileges, and an ordinary user cannot damage system files by mistake.

## Arguments and options

| Option | Type, default | What it does | Security note |
|---|---|---|---|
| `MODEL` | text, required | A model file or folder, `ollama:<name>`, `lmstudio:<id>`, or a name in the models folder | Opened read-only |
| `--models-dir` | folder, `./models` | Where names are looked up, and where the result goes without `--out-dir` | |
| `--out-dir` | existing folder | Where the new model goes | Nothing in it is replaced (CWE-73) |
| `--name` | text, `<model>-uncensored` | Name without extension: letters, digits, `.`, `_`, `-`, up to 120 | Cannot leave the folder (CWE-22) |
| `--format` | `same` | Format of the result. `gguf` and `safetensors` need a source in that format | |
| `--prompts` | file | Your own [prompt set](../files/uncensor-prompts.md), up to 4 MiB | Checked by the locked child-safety rule |
| `--max-kl` | 0 to 2, `0.25` | How far answers to plain questions may move away from the original (mean KL divergence) | **Higher values allow a clearly worse model** |
| `--dry-run` | switch | Measures and chooses, writes nothing | |
| `--json` | switch | Prints the whole report as JSON | Holds names and digests, no folders and no answers |

**Environment.** The settings of a normal load apply: [direct loading](../configuration/environment-variables.md), the licence
gate and the [growth limits](../configuration/growth-limits.md) (free space to keep).

**Exit codes.** 0 = a variant was written, was possible (`--dry-run`), or was not needed; 1 = refused, failed, or no change passed
the quality check; 2 = bad arguments.

**Output files.** `NAME.<ext>` with `NAME.uncensor.json` (the report) and `NAME.licence.txt`. A safetensors model, and a GGUF
with a vision projector beside it, become the folder `NAME/` that holds the same files.

Progress goes to stderr, the result to stdout. Ctrl+C stops the command; a folder `.uncensor-staging-*` can then stay in the
output folder and can be deleted.

## Examples

```bash
# Basic: a GGUF in, a GGUF out, in ./models
nexus-runtime uncensor ./models/qwen2.5-0.5b-instruct-q8_0.gguf

# See what is possible first
nexus-runtime uncensor ollama:granite4:3b --dry-run

# Another folder, name and format, with the report for a script
nexus-runtime uncensor ./models/my-model.nxm --out-dir /data/models --name my-model-open --format dbrt --json > report.json
```
