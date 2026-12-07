# `nexus-ollama dbrt-pack`, `dbrt-unpack`, `dbrt-verify`

Convert any model the engine runs to the `.dbrt` container and back, and check `.dbrt` files (`DBRT-NX-1`).
Specification: [`specs/dbrt-container.md`](../specs/dbrt-container.md). Feature page:
[`features/dbrt-container.md`](../features/dbrt-container.md).

**Privileges:** an ordinary user. Nothing needs root or a GPU. Outputs are written mode 0600 on Unix.

## `dbrt-pack`

```
nexus-ollama dbrt-pack <SOURCE> --output <model.dbrt> [--transcode q8_0|q4_0|f16] [--models-dir DIR]
```

| Argument / flag | Type | Default | Meaning |
|---|---|---|---|
| `SOURCE` | path or `ollama:<name:tag>` | required | `.nexus`, compiled `.nxm`, `.dbrt` (detected by magic), a `.gguf` file, a `.safetensors` file or Hugging Face folder, or an installed Ollama model |
| `-o`, `--output` | path | required | output `.dbrt` file; must not be the input |
| `--transcode` | `q8_0`, `q4_0`, `f16` | `q8_0` | GGUF / safetensors sources only: how tensors the engine cannot run as stored (K-quants, BF16, IQ, MXFP4) are converted; runnable tensors are copied unchanged |
| `--models-dir` | path | Ollama default | Ollama models root for `ollama:` sources |

`.nexus`, `.nxm` and `.dbrt` inputs are verified against their recorded digests before copying (a `.nexus`
file without a payload digest is copied with a warning). Prints a JSON report: `file_bytes`, `tensors`,
`weight_bytes`, `family`.

## `dbrt-unpack`

```
nexus-ollama dbrt-unpack <model.dbrt> --output <model.nexus>
```

Verifies every tensor of the `.dbrt` file, then writes a `.nexus` v1 file with the same manifest and tensor bytes
(through the compiler's staging writer: payload SHA-256 recorded, atomic rename).

## `dbrt-verify`

```
nexus-ollama dbrt-verify <model.dbrt>
```

Checks the header, extents, manifest digest and the SHA-256 of every tensor. Prints `verified`, `format`,
`file_size_bytes`, `tensors`, `family`, `meta`.

## Exit codes and output

0 success (JSON on stdout); 1 any refusal or error (one line on stderr, no stack trace, no file contents).

## Security implications

* No flag disables verification. Loading in the runtime honours `NEXUS_VERIFY_WEIGHTS=0` (INSECURE, trusted local
  files only), as for `.nexus` files.
* A `.dbrt` file named `.nexus` or `.nxm` is refused by every loader (CWE-436).

## Examples

```
nexus-ollama dbrt-pack models/qwen.nexus -o models/qwen.dbrt
nexus-ollama dbrt-pack ~/Downloads/model-Q4_K_M.gguf -o models/model.dbrt --transcode q8_0
nexus-ollama dbrt-pack ollama:llama3.2:1b -o models/llama.dbrt
nexus-ollama dbrt-verify models/qwen.dbrt
nexus-ollama dbrt-unpack models/qwen.dbrt -o /tmp/qwen.nexus
nexus-ollama inspect models/qwen.dbrt
```
