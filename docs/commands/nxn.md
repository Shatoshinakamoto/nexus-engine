# `nexus-runtime nxn`: measure a model and write or check its signed `.nxn` profile

Feature page: [`features/neuro-synaptic-nxn.md`](../features/neuro-synaptic-nxn.md). Format:
[`files/nxn-format.md`](../files/nxn-format.md).

```text
nexus-runtime nxn profile --model M.nexus [--out F.nxn] [--eps E] [--percentile P] [--max-rise-percent R]
                          [--calibration-text FILE] [--eval-text FILE] [--key KEY.pk8]
nexus-runtime nxn inspect --model M.nexus [--file F.nxn] [--trust KEYID ...] [--key KEY.pk8]
```

**Privileges:** a normal user. Never run as root or administrator: the signing key is created owner-only in the
user's profile. Offline only; no network access.

**Output:** JSON on stdout. Success: `{"ok": true, ...}`, exit code 0. Refusal (`inspect`): `{"ok": false,
"refused": "<code>"}` on stdout, a one-line error on stderr, exit code 1. Other errors: one line on stderr, exit code 1.

**Environment:** `NEXUS_UPDATE_KEY` (signing key file, shared with `.nxu` updates); see
[`update.md`](update.md) for the default location. `NEXUS_NNS_GATE` is ignored here: `profile` sets the gate itself
and always leaves it off.

## `nxn profile`

Loads the model, measures perplexity on an evaluation passage with the gate off, at `sffn` 0.9 to 0.5 and with a
calibrated per-layer profile, picks a suggestion, signs and writes the file. Never overwrites.

| Option | Type | Default | Allowed | What it does / security note |
|---|---|---|---|---|
| `--model` | path | required | a `.nexus` file that records a payload digest | The model to measure; refused if it has no digest (nothing to bind to). |
| `--out` | path | `<model>.nxn` | a path that does not exist | Output file; created with create-new plus a hard link (CWE-367). |
| `--eps` | float | `0.05` | `0.001..=0.5` | Energy fraction calibration may drop per vector. |
| `--percentile` | float | `0.9` | `0.5..=1` | Percentile of per-token needs used per layer (higher is safer). |
| `--max-rise-percent` | float | `3.0` | `0..=100` | Largest perplexity rise a suggestion may cost. |
| `--calibration-text` | path | built-in passage | regular file, at most 64 KiB, UTF-8 | Text the per-layer profile is calibrated on. Symlinks refused. |
| `--eval-text` | path | built-in passage (about 90 tokens) | same | Text perplexity is measured on. Longer text gives a firmer suggestion. |
| `--key` | path | `NEXUS_UPDATE_KEY` or the per-user key | a PKCS#8 Ed25519 key file | Signing key; created (0600) if it does not exist. Keep it private. |

## `nxn inspect`

Verifies a profile against a model and prints it. Trusts this installation's key (only if its key file already
exists; `inspect` never creates a key) plus every `--trust` id.

| Option | Type | Default | Allowed | What it does / security note |
|---|---|---|---|---|
| `--model` | path | required | a `.nexus` file | The model the profile must match (base digest). |
| `--file` | path | `<model>.nxn` | regular file, at most 4 MiB | The profile. Symlinks refused. |
| `--trust` | string, repeatable | none | 16 lowercase hex characters | Also accept this signing key id. Only add keys you know. |
| `--key` | path | `NEXUS_UPDATE_KEY` or the per-user key | a key file | Whose id is trusted as "this installation". |

## `nxn perplexity` (NXLLM N1, added 2026-12-07)

Measures the perplexity of a model over a text file, token by token on a fresh state with the activation gate
off, and prints `{"model", "tokens", "perplexity", "ms_per_token"}` as JSON. It writes nothing and needs no key.
The model may be a `.nexus`, `.nxm` or GGUF file. Only the model's file name is printed, never its path.

| Option | Type | Default | Allowed | What it does / security note |
|---|---|---|---|---|
| `--model` | path | required | a model file the runtime loads | The model to measure. |
| `--text` | path | required | regular UTF-8 file, at most 64 KiB | Evaluation text. Symlinks and bigger files are refused (CWE-400). |
| `--max-tokens` | integer | `512` | `2..=4096` | Score at most this many tokens of the text. |

Used by `scripts/real/nxllm_fidelity_report.py` (see [`real-measurement-scripts.md`](real-measurement-scripts.md)).

## `nxn efferent` (OGEC-13)

Writes a signed efferent profile: the output-side defaults measured for one generator component. Only the
`sd-turbo` preset exists (values from the OGEC plan, sections 9.1, 9.2, 9.10 and 9.12). The component is the
SD-Turbo U-Net file, named by its SHA-256 (the same digest the image engine records). Never overwrites.

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--component-dir` | path | required | an SD-Turbo folder with `unet/diffusion_pytorch_model.safetensors` | The component the numbers belong to. |
| `--preset` | string | `sd-turbo` | `sd-turbo` | Which measured values to write (allow-list). |
| `--out` | path | `<component-dir>/efferent.nxn` | a path that does not exist | Output file (create-new). |
| `--key` | path | `NEXUS_UPDATE_KEY` or the per-user key | a PKCS#8 Ed25519 key file | Signing key; created (0600) if missing. |

## `nxn inspect-efferent` (OGEC-13)

Verifies an efferent profile against the component and prints it as JSON; exit code 1 when refused
(`{"ok": false, "refused": "<code>"}`).

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--component-dir` | path | required | an SD-Turbo folder | The component the profile must match. |
| `--file` | path | `<component-dir>/efferent.nxn` | regular file, at most 4 MiB | The profile. |
| `--trust` | string, repeatable | none | 16 lowercase hex characters | Also accept this signing key id. |
| `--key` | path | `NEXUS_UPDATE_KEY` or the per-user key | a key file | Whose id is trusted as "this installation" (only if it exists). |

A profile only suggests values; nothing applies it automatically yet. Check script:
`scripts/real/ogec_efferent_check.sh <nexus-runtime> <sd-turbo-dir>` (write, inspect, and four refusals).

## Examples

```bash
# Basic: profile and check.
nexus-runtime nxn profile --model ~/models/qwen05.nexus
nexus-runtime nxn inspect --model ~/models/qwen05.nexus

# Common: stricter quality budget and your own evaluation text.
nexus-runtime nxn profile --model ~/models/phi4.nexus --max-rise-percent 1 --eval-text my-domain.txt

# Efferent profile for SD-Turbo, then check it.
nexus-runtime nxn efferent --component-dir ~/models/sd-turbo
nexus-runtime nxn inspect-efferent --component-dir ~/models/sd-turbo

# Perplexity of a converted model over a public-domain passage.
nexus-runtime nxn perplexity --model model.nexus --text tests/fixtures/nxllm/eval-ljspeech-lj001.txt --max-tokens 512
# Advanced: check a profile a colleague signed.
nexus-runtime nxn inspect --model ~/models/qwen05.nexus --file shared.nxn --trust 0123456789abcdef
```
