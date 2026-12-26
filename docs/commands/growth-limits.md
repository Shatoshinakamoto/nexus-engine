# `nexus-runtime growth-limits`

Show or change the growth limits policy: the most parameters and disk space a grown or merged model may reach and the
free space to keep. Feature page: [`features/growth-limits.md`](../features/growth-limits.md); file format:
[`configuration/growth-limits.md`](../configuration/growth-limits.md).

```
nexus-runtime growth-limits [--file PATH] [--set-max-params-b B] [--set-max-storage-gib G] [--set-min-free-gib G] [--reset]
```

**Privileges.** An ordinary user. It writes only the policy file in the user's own config folder. Do not run it as
root or Administrator.

## Options

| Option | Type, default | What it does | Security note |
|---|---|---|---|
| `--file` | path; `NEXUS_GROWTH_LIMITS` or the per-user default | Policy file to read and write. | Must be a regular file (links refused, CWE-59). |
| `--set-max-params-b` | decimal billions | Sets the parameter cap; `0` removes it. | Range-checked (CWE-20). |
| `--set-max-storage-gib` | decimal GiB | Sets the storage cap; `0` removes it. | Range-checked. |
| `--set-min-free-gib` | decimal GiB | Sets the free space to keep; `0` turns the check off. | `0` removes the disk-full guard; not recommended. |
| `--reset` | flag | Starts from the defaults (no caps, 10 GiB free) before applying other `--set-*` flags. | Use it to repair a broken file. |

Without `--set-*` or `--reset` it only prints. Output (JSON on stdout): `file`, `saved`, `stored` (what the file
holds), `effective` (after `NEXUS_GROWTH_*` overrides) and `summary`. Exit code 0 on success; non-zero with a message
on stderr when the file is invalid or a value is out of range.

## `grow` flags that use the policy

| Option | Type | What it does |
|---|---|---|
| `--growth-limits` | path | Policy file for this grow. |
| `--max-params-b` | decimal billions | Parameter cap for this grow only (overrides the file and env); `0` = no cap. |
| `--max-storage-gib` | decimal GiB | Storage cap for this grow only, counting the `--into` `.nxm`; `0` = no cap. |
| `--min-free-gib` | decimal GiB | Free space to keep for this grow only; `0` = off. |

`--max-output-gib` (default 2048) still applies as well; the stricter of the two wins.

## Examples

```
# Basic: show the current limits
nexus-runtime growth-limits

# Common: cap at 600B and 400 GiB, keep 10 GiB free
nexus-runtime growth-limits --set-max-params-b 600 --set-max-storage-gib 400 --set-min-free-gib 10

# Advanced: a project-local policy file, used for one grow into a .nxm
nexus-runtime growth-limits --file A:/nexus-tests/grow/limits.json --reset --set-max-storage-gib 900
nexus-runtime grow --plan big.json --out A:/nexus-tests/grow/big.gguf --growth-limits A:/nexus-tests/grow/limits.json \
  --store A:/nexus-store --root work=A:/nexus-tests/grow --into A:/nexus-tests/grow/family.nxm --component-id big
```
