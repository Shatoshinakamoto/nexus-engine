# `nexus-runtime licence-pool`

Show which components of a `.nxm` composite a licence set allows the runtime to load (D31 runtime licence pools,
LIC-4). Read-only. Feature page: [`../features/licence-detection-and-pools.md`](../features/licence-detection-and-pools.md).
HTTP twin: `POST /v1/nexus/composites/licence-pool` (body `{"container_name": "...", "policy": {...}}`, same answer
under `selection`).

## Synopsis

```
nexus-runtime licence-pool CONTAINER [--accept ID[,ID...]]... [--allow-unknown] [--use USE[,USE...]]...
```

**Privileges:** an ordinary user; nothing is loaded or written.

## Arguments and flags

| Flag / argument | Type | Default | Allowed values | What it does |
|---|---|---|---|---|
| `CONTAINER` | path | required | a `.nxm` v2.1 composite | The composite to evaluate |
| `--accept` | list, repeatable, comma-separated | empty (accepts nothing) | registry ids (`apache-2.0`) or SPDX ids (`Apache-2.0`), at most 64 | Licences the person accepts. Every licence id in a component's declaration must be here |
| `--allow-unknown` | switch | off | — | **Explicit exception:** components with no or an unrecognised licence count as allowed. Use only when the person has checked the terms themselves |
| `--use` | list, repeatable | empty | `train`, `redistribute`, `copy-outputs` | Uses this run needs; `train` refuses components with use-restricted terms (RAIL, Llama, Gemma, FLUX-dev) |

`--allow-unknown` is the only flag that loosens anything; it is off by default and never implied.

## Output (JSON on stdout)

`outcome` (`routed`, `routed_partial`, `licence_pool_denied`, `invalid_policy`), `allowed[]`, `excluded[]`,
`units[]` (`id`, `scope`, `required`, `licences`, `outcome`), `reason`. See the feature page for every value.

## Environment variables

None.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | `routed` or `routed_partial` |
| 3 | `licence_pool_denied` or `invalid_policy` |
| other non-zero | the container could not be opened, or bad arguments |

## Examples

```bash
# Basic
nexus-runtime licence-pool team.nxm --accept apache-2.0
# Common: a commercial project that accepts the usual permissive licences
nexus-runtime licence-pool team.nxm --accept apache-2.0,mit,bsd-3-clause,cc0-1.0,cc-by-4.0
# Advanced: fine-tuning run, RAIL accepted for inference but refused for training
nexus-runtime licence-pool team.nxm --accept mit,openrail++ --use train
```
