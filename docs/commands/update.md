# `nexus-runtime update`: sign, verify and inspect `.nxu` model updates

Feature page: [`features/nxu-updates.md`](../features/nxu-updates.md). Format: [`files/nxu-format.md`](../files/nxu-format.md).

```text
nexus-runtime update sign    --adapter A.safetensors --base B.safetensors --out X.nxu --arch FAMILY --alpha N [options]
nexus-runtime update verify  X.nxu --base B.safetensors [--arch FAMILY] [--max-rel-norm R] [--max-mib N]
nexus-runtime update inspect X.nxu [--max-mib N]
```

**Privileges:** a normal user. Never run as root or administrator: the key file is created owner-only in the user's
profile. Offline only; no network access.

**Output:** JSON on stdout. On success `{"ok": true, ...}`, exit code 0. On refusal `{"ok": false, "refusal": "<code>"}`,
exit code 1, and a one-line error on stderr. Reason codes are listed in [`files/nxu-format.md`](../files/nxu-format.md).

**Environment:** `NEXUS_UPDATE_KEY` (signing key file). When unset, the key is `update-signing/ed25519.pk8` in the folder of
the growth-limits policy file: `%APPDATA%\nexus\` on Windows, `$XDG_CONFIG_HOME/nexus/` (or `~/.config/nexus/`)
elsewhere, or the folder of `NEXUS_GROWTH_LIMITS` when that is set.

## `update sign`

Signs a LoRA adapter for a base model into a new `.nxu`. PEFT names (`base_model.model.` prefix) are accepted. The
signer verifies its own output against the base before writing and never overwrites an existing file.

| Option | Type | Default | Allowed | What it does / security note |
|---|---|---|---|---|
| `--adapter` | path | required | `.safetensors` with `<target>.lora_A.weight` / `.lora_B.weight` | Untrusted input, read through the bounds-checked reader. |
| `--base` | path | required | single-file `.safetensors` | Hashed (SHA-256) and shape-checked. |
| `--out` | path | required | must not exist | Written via `.part` + hard link (CWE-59). |
| `--arch` | string | required | `[a-z0-9._-]`, 1-32 | Base family id in the manifest. |
| `--alpha` | number | required | above 0, at most 1000 | LoRA alpha; scaling is alpha / rank. |
| `--rows` | integer | 0 | 0 to 1e12 | Claim only. |
| `--steps` | integer | 0 | 0 to 1e12 | Claim only. |
| `--dp-epsilon` | number | none | 0 to 1e6 | Claim only; the network mode will rely on its own accountant. |
| `--clip-norm` | number | 0 | 0 to 1e6 | Claim only. |
| `--parent` | hex | none | 64 lowercase hex | Provenance chain. |
| `--lifetime-days` | integer | 30 | 1 to 30 | Validity window (replay limit, CWE-294). |
| `--key` | path | see Environment | file path | Created on first use (0600 in a 0700 folder). **Keep it private**: anyone with it can sign as you. |

## `update verify`

Runs every verifier check. Use this before using an update from anyone.

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `FILE` | path | required | regular file, no symlink | The untrusted update. |
| `--base` | path | required | single-file `.safetensors` | The base you trust. |
| `--arch` | string | none | family id | Also require this family. |
| `--max-rel-norm` | number | 0.05 | above 0, at most 1 | Cap of the relative change per target. Raising it weakens the poisoning bound. |
| `--max-mib` | integer | 256 | 1 to 4096 | Largest file read (checked before reading). |

## `update inspect`

Checks structure, canonical form, manifest, signature, validity and body hash, then prints the manifest and tensor
table. It does **not** check the update against a base: use `verify` for that.

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `FILE` | path | required | regular file | The untrusted update. |
| `--max-mib` | integer | 256 | 1 to 4096 | Largest file read. |

## Examples

```bash
# Basic
nexus-runtime update inspect shared.nxu

# Common: sign, then verify before passing it on
nexus-runtime update sign --adapter run1/adapter.safetensors --base models/base.safetensors \
  --out run1.nxu --arch qwen2 --alpha 16 --rows 5000 --steps 400
nexus-runtime update verify run1.nxu --base models/base.safetensors --arch qwen2

# Advanced: stricter cap, separate project key, DP claim, provenance chain
NEXUS_UPDATE_KEY=$HOME/.config/nexus/update-signing/lab.pk8 \
nexus-runtime update sign --adapter gen2.safetensors --base base.safetensors --out gen2.nxu \
  --arch llama --alpha 8 --dp-epsilon 8 --clip-norm 1 --parent "$(sha256sum gen1.nxu | cut -d' ' -f1)" --lifetime-days 7
nexus-runtime update verify gen2.nxu --base base.safetensors --max-rel-norm 0.02
```
