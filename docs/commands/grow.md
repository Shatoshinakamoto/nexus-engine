# `nexus-runtime grow` and `nexus-runtime grow-scan`

**Purpose.** **Expand** [`grow`] writes a bigger GGUF model from smaller ones: depth up-scaling, FFN widening or MoE up-cycling.
It can also **Bundle .nxm** [`--into`] the result into a `.nxm` v2.1 composite. `grow-scan` lists which local models can expand [grow] together and how
many experts reach a target size. Background and security: [`docs/features/model-growth.md`](../features/model-growth.md) and [`docs/features/building-from-existing-models.md`](../features/building-from-existing-models.md).

**Synopsis.**

```
nexus-runtime grow --plan PLAN.json --out OUT.gguf [--max-output-gib N]
                   [--store DIR] [--root ALIAS=DIR]... [--into FILE.nxm] [--component-id ID] [--replace ID]
nexus-runtime grow-scan [PATH]... [--target-b B] [--ollama] [--lmstudio]
```

**Privileges.** Any ordinary user, with read access to the model files and write access to the output folder. Never
run it as root or Administrator. Growth needs no privileges, and an ordinary user cannot overwrite system files by
mistake.

## `grow` options

| Option | Type, default | What it does | Security note |
|---|---|---|---|
| `--plan` | path, required | JSON plan (schema below). At most 4 MiB. | Unknown fields are refused (CWE-20). |
| `--out` | absolute `.gguf` path, required | Output file. It must not exist. | Never overwrites, not even a source (CWE-59, CWE-367). |
| `--max-output-gib` | integer GiB, 2048 | Refuses before writing if the computed output size is larger. | Disk exhaustion guard (CWE-400). Set it below the free space. |
| `--store` | folder | Component store for `nxm:` sources and `--into`. Required with either. | Content-addressed, anti-rollback ledger. |
| `--root` | `ALIAS=DIR`, repeatable | Approved folder for linked components. The alias is lower-case `a-z0-9._-`. | Linked paths are confined to these folders (CWE-22). Do not approve a whole drive. |
| `--into` | `.nxm` path | Adds the grown model as a linked `backbone` component (new generation). Creates the container if missing. | `--out` must be inside one `--root`. |
| `--component-id` | id, `grown` | Id of the new component. | Allow-listed characters, 1 to 64 long. |
| `--replace` | component id | With `--into`: swaps that component for the grown one in one generation. | The old bytes stay until `compact`. |
| `--growth-limits` | path | Growth limits policy file (default `NEXUS_GROWTH_LIMITS` or the per-user file). | A broken file stops the grow (fail closed). |
| `--max-params-b` | decimal billions | Parameter cap for this grow; `0` = no cap. Checked before writing. | CWE-770. See [`growth-limits.md`](growth-limits.md). |
| `--max-storage-gib` | decimal GiB | Storage cap for the output plus the `--into` `.nxm`; `0` = no cap. Checked before writing. | CWE-400. |
| `--min-free-gib` | decimal GiB | Free space to keep on the output drive, before and during the write; `0` = off. | `0` removes the disk-full guard. |

## Plan schema

| Key | Type, default | Methods | Meaning |
|---|---|---|---|
| `method` | `depth`, `widen` or `moe`, required | all | The technique. |
| `base` | path or `nxm:FILE#ID`, required | all | Metadata, tokenizer, embeddings and output head come from it, plus attention for `widen` and `moe`. |
| `segments` | list of `{model, from, to}` | depth | Layer ranges `[from, to)` in output order. 1 to 64 segments, at most 1024 layers in total. |
| `ffn_sources` | list of `{model, weight}` | widen | 2 to 32 sources, weight in (0, 4]. List the base too if it should keep its own FFN. |
| `experts` | list of paths | moe | 2 to 256 experts. Repeats are allowed. |
| `experts_per_token` | integer, 2 | moe | 1 to min(16, experts). |
| `router` | `random` or `tokens`, `random` | moe | Router initialisation. |
| `router_tokens` | list of token-id lists | moe with `tokens` | One list per expert, 1 to 4096 ids each. |
| `seed` | integer, 7 | moe | Random router seed. |
| `name` | string | all | Output `general.name`, 1 to 96 printable characters. |
| `allow_unrelated` | boolean, `false` | all | Skips the kinship refusal. Without it, a source whose mean weight cosine with the base is below 0.8 is refused, because mixing separately trained models gives garbage. For experiments only. |

**Output** is JSON on stdout: the `GrowReport` fields (method, architecture, base and output parameters, layers,
feed-forward length, experts, tensor counts by how they were written, `function_preserving`, sources, output sha256 and
bytes, notes, and `kinship`: one `{source, cosine, tensors}` entry per non-base source, by file name), plus `seconds`, and `nxm_generation` and `nxm_component_id` with `--into`.

**Exit codes.** 0 on success; 1 when the grow or the `.nxm` update is refused (a message on stderr, no host paths);
2 on bad arguments.

**Environment variables.** None for `grow`. `grow-scan --ollama` reads `OLLAMA_MODELS`, and `--lmstudio` reads
`LMSTUDIO_MODELS` ([environment variables](../configuration/environment-variables.md)).

## `grow-scan` options

| Option | Type, default | What it does |
|---|---|---|
| `PATH...` | files or folders | GGUF files, or folders searched four levels deep. `mmproj` projectors are skipped, and symlinked folders are not entered (CWE-59). |
| `--target-b` | number, 600 | Target size in billions of parameters. 0 means no target. |
| `--ollama` | flag | Adds the Ollama models folder. Cloud-only models and missing weights go to `skipped` with a reason. |
| `--lmstudio` | flag | Adds the LM Studio folder. Projectors and safetensors folders go to `skipped`. |

**Output** is JSON with three lists:

- `models`: path, source, name, architecture, layers, embedding, feed-forward size, parameters, bytes, experts.
- `groups`: signature, `moe_capable`, models, `dense_parameters`, `per_expert_parameters`, `experts_for_target`,
  `approx_bytes_for_target`, `target_reachable`.
- `skipped`: the models left out, each with a reason.

Only headers are read.

## Examples

Basic. Net2Net widening, which doubles the FFN and keeps the base's function:

```json
{"method": "widen", "base": "/m/qwen3-0.6b.gguf",
 "ffn_sources": [{"model": "/m/qwen3-0.6b.gguf", "weight": 0.5}, {"model": "/m/qwen3-0.6b.gguf", "weight": 0.5}]}
```

Common. SOLAR-style depth up-scaling of a 32-layer model to 48 layers:

```json
{"method": "depth", "base": "/m/a.gguf",
 "segments": [{"model": "/m/a.gguf", "from": 0, "to": 24}, {"model": "/m/a.gguf", "from": 8, "to": 32}]}
```

Advanced. An MoE from distinct fine-tunes, added to an existing `.nxm` and grown again from it:

```
nexus-runtime grow --plan moe.json --out A:/nexus-tests/grow/moe8.gguf --max-output-gib 400 \
  --store A:/nexus-store --root work=A:/nexus-tests/grow --into A:/nexus-tests/grow/family.nxm --component-id moe8
# a later plan can read it back:  "base": "nxm:A:/nexus-tests/grow/family.nxm#moe8"
```

Plan for a 600B target from the models installed on this machine:

```
nexus-runtime grow-scan --ollama --lmstudio --target-b 600 > scan.json
```

## Licence of the grown model (D31, LIC-3, added 2026-12-05)

The grow report JSON has a `licence` object: `spdx` (the SPDX `AND` of every distinct source licence, or
`NOASSERTION` when any source is unknown), `flags` (union; `permissive` / `commercial-allowed` only when every
source has them) and `sources[]` (`source` file name or `<container>#<component>`, `declared`, `flags`,
`evidence`). With `--into`, the same record is written as the grown component's licence in the `.nxm`, so the
runtime licence manifest and `licence-pool` see it. `nxm:` sources use their component licence record; file
sources are detected from the GGUF header and the folder's README/LICENSE. See
[`../features/licence-detection-and-pools.md`](../features/licence-detection-and-pools.md).

## Related

- Quality measurement: `tests/real/production/live_grow_quality.py`, which runs llama.cpp perplexity and one greedy
  prompt per model.
- End-to-end evidence driver: `tests/real/production/live_grow_models.py`.
- Desktop and HTTP (added 2026-11-30): NEXUS Desktop › Models › Model Workshop › **Grow** runs the same scan
  (`POST /v1/nexus/grow/scan`) and the same grow as a runtime job (`POST /v1/nexus/jobs/grow`, body `plan`,
  `output_name`, `max_output_gib`, `publish`, `confirmed`). Plain GGUF and Ollama-blob sources only; `nxm:` sources and
  `--into` stay on the command line. See [`features/desktop-native-runtime.md`](../features/desktop-native-runtime.md).
