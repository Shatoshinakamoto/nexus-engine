# `nexus-runtime generations`: stored adapter generations

Manage the adapter generations of the models `serve` can load, in any format (roadmap NT-05 and, for formats other than
`.nexus`, CSH-60; [feature](../features/adapter-generations.md)).
Works offline on the models folder; a running `serve` sees the changes the next time it loads the model (or use
`POST /v1/nexus/adapters/generations` to change a loaded model at once).

## Synopsis

```text
nexus-runtime generations [--models-dir DIR] list
nexus-runtime generations [--models-dir DIR] add MODEL FILE.nxu [--enable]
nexus-runtime generations [--models-dir DIR] enable MODEL UPDATE_ID
nexus-runtime generations [--models-dir DIR] disable MODEL
nexus-runtime generations [--models-dir DIR] delete MODEL UPDATE_ID
nexus-runtime generations [--models-dir DIR] chain MODEL UPDATE_ID
```

**Privileges:** a normal user who can read the model and write the models folder. No root or admin rights.

## Options

| Option | Type | Default | What it does |
|---|---|---|---|
| `--models-dir` | path | `./models` | The models folder, as for `serve --models-dir`. The store is `<dir>/.nexus-generations/`. |

## Subcommands

| Subcommand | Arguments | What it does |
|---|---|---|
| `list` | | Every model's index (generations, enabled one, base hash) as JSON. |
| `add` | `MODEL` (the name `serve` uses: a file in the models folder without its ending, or for example `ollama--qwen2.5--0.5b`), `FILE` (`.nxu`), `--enable` (flag, off) | Loads the model, fully verifies the update against it, checks the caps, stores a copy. `--enable` also makes it the enabled generation. |
| `enable` | `MODEL`, `UPDATE_ID` (full id or a unique prefix of at least 8 hex) | Makes it the generation applied at load. |
| `disable` | `MODEL` | No generation is applied at load; all stay stored. |
| `delete` | `MODEL`, `UPDATE_ID` | Removes the entry and its file. Refused for the enabled one and for a stored parent of another generation. |
| `chain` | `MODEL`, `UPDATE_ID` | Provenance chain newest first; `present: false` marks a parent that is not stored here. |

## Security notes

- The model name is checked like a server model name (no separators, `..`, `:` or NUL; CWE-22). The store folder is
  a hash of the name.
- `add` runs the full `.nxu` verifier against the exact model file (CWE-345) and applies the growth limits
  (`NEXUS_GROWTH_*`, `growth-limits.json`; CWE-400).
- No flag weakens a check. There is no force option.
- An adapter from the community appears in `list` with a `hub` part. Stop it with `nexus share stop` rather than with
  `disable` and `delete`: only that brings back the generation that was enabled before it.

## Environment variables

`NEXUS_GROWTH_LIMITS`, `NEXUS_GROWTH_MAX_STORAGE_GIB`, `NEXUS_GROWTH_MIN_FREE_GIB` (see
[growth-limits](growth-limits.md)).

## Exit codes and output

`0` on success with JSON on standard output; non-zero with a one-line reason on standard error (for example
`the update was refused: wrong_base`).

## Examples

```bash
# Basic: what is stored
nexus-runtime generations --models-dir ./models list

# Common: keep a trained adapter and use it from now on
nexus-runtime train-lora ./models/tiny.nexus --data notes.jsonl --out ./out/lora.nxu
nexus-runtime generations --models-dir ./models add tiny ./out/lora.nxu --enable

# Common: the same for a GGUF file (serve calls ./models/small.gguf `small`)
nexus-runtime generations --models-dir ./models add small ./out/small-lora.nxu --enable

# Advanced: roll back to an earlier generation, then remove the newer one
nexus-runtime generations --models-dir ./models chain tiny 3f9a1c2e
nexus-runtime generations --models-dir ./models enable tiny 77b0d4aa
nexus-runtime generations --models-dir ./models delete tiny 3f9a1c2e
```
