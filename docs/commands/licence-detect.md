# `nexus-runtime licence-detect`

Detect the licence of a model file, a model folder, a `.nxm` composite, or (with `--project`) a software project.
Prints one licence id from `registry/unx-license-flags.json` or `unknown`, with the evidence (D31, LIC-1/LIC-2).
Feature page: [`../features/licence-detection-and-pools.md`](../features/licence-detection-and-pools.md).

## Synopsis

```
nexus-runtime licence-detect [--project] PATH
```

**Privileges:** an ordinary user. It only reads a few small files (never as root; nothing is written).

## Arguments and flags

| Flag / argument | Type | Default | Allowed values | What it does |
|---|---|---|---|---|
| `PATH` | path | required | file or folder | A weight file (`.gguf`, `.safetensors`, `.onnx`, pickle checkpoints are named but never opened), a model folder, a `.nxm` composite, or a project folder with `--project` |
| `--project` | switch | off | — | Read `PATH` as a software project: `package.json` / `Cargo.toml` / `pyproject.toml` `license`, then LICENSE / COPYING texts |

No flag widens anything; there are no dangerous flags.

## What is read

| Input | Read how |
|---|---|
| GGUF / safetensors / ONNX | Header only, through the bounded readers of `nexus-detect` |
| `README.md` | YAML front matter `license:` (line-based, no YAML library) |
| `LICENSE`, `LICENCE`, `COPYING` (+ `.md`/`.txt`) | At most 256 KiB, matched by stable phrases |
| `.nxm` | Component licence records through the composite parser (`runtime_license_manifest`) |

Symbolic links and non-regular files are skipped. Evidence names files only, never full paths.

## Output (JSON on stdout)

| Key | Meaning |
|---|---|
| `id` | Registry id or `unknown` |
| `spdx` | SPDX id of `id` (`NOASSERTION` for unknown) |
| `flags` / `restriction_flags` | Registry flags / page-03 restriction flags |
| `decided_by` | `nxm_component`, `weight_header`, `model_card`, `ollama_layer`, `licence_file`, `package_manifest`, or null |
| `conflict` | `true` when sources named different licences (then `id` is `unknown`) |
| `evidence[]` | `{source, file, declared, id}` per source |
| `notes[]` | Why something was skipped |

## Environment variables

None.

## Exit codes

`0` on any detection result (including `unknown`); non-zero only when a `.nxm` cannot be opened or the arguments are wrong.

## Examples

```bash
# Basic: a Hugging Face snapshot folder
nexus-runtime licence-detect ~/models/Qwen2.5-0.5B-Instruct
# Common: the project you are about to send to the network (P2P-AI pre-ticks from this)
nexus-runtime licence-detect --project .
# Advanced: a composite, then the per-component view
nexus-runtime licence-detect ~/models/team.nxm && nexus-runtime licence-pool ~/models/team.nxm --accept apache-2.0
```
