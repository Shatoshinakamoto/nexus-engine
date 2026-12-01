# `nexus-runtime network-training`: models that train over the network

Turns network training on or off per model and shows what each model's inbox has done (roadmap NT-08,
[feature](../features/network-training.md)). Changes only the policy file; the running server picks it up on its next
tick.

## Synopsis

```text
nexus-runtime network-training [--policy FILE] [--models-dir DIR] status
nexus-runtime network-training [--policy FILE] enable MODEL [--publish]
nexus-runtime network-training [--policy FILE] disable MODEL
```

**Privileges:** a normal user who can write the per-user configuration folder. No root or admin rights.

## Options

| Option | Type | Default | What it does |
|---|---|---|---|
| `--policy` | path | `NEXUS_NETWORK_TRAINING` or `network-training.json` next to the growth limits file | Policy file ([configuration](../configuration/network-training.md)). |
| `--models-dir` | path | `./models` | Models folder, for the inbox counters in `status`. |

## Subcommands

| Subcommand | Arguments | What it does |
|---|---|---|
| `status` | | The policy and, per listed model, the inbox counters: accepted, duplicates, refusals by code, strikes, rounds, last round, published ids, waiting updates (JSON). |
| `enable` | `MODEL`, `--publish` (flag, off) | Adds or enables the model. With `--publish`, merged rounds and the model's own enabled local generation are shared too. |
| `disable` | `MODEL` | Stops network training for the model. Its stored generations stay. |

## Security notes

- `--publish` shares updates with other machines. With `require_dp` on (the default), only updates with a DP claim
  within the limit are shared. Updates are deltas, never data, but treat publishing as making the update public.
- Enabling does not open the network by itself. The swarm must be on with consent and `share_nxu`.
- The model name is validated like a server model name (CWE-22).

## Exit codes and output

`0` with JSON on standard output; non-zero with a one-line reason (for example an invalid model name or an invalid
policy file).

## Examples

```bash
# Basic: what is set up
nexus-runtime network-training status

# Common: receive and merge updates for one model, but do not share
nexus-runtime network-training enable support-assistant

# Advanced: a lab policy file and models folder, sharing on
nexus-runtime network-training --policy ./lab/network-training.json --models-dir ./lab/models enable tiny --publish
nexus-runtime network-training --policy ./lab/network-training.json --models-dir ./lab/models status
```
