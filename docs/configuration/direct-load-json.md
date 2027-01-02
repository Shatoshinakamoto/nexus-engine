# `direct-load.json` (direct model loading setting)

Machine-wide setting of [direct model loading](../features/direct-model-loading.md) (`NFL-1`).

- **Location:** `<models dir>/direct-load.json` (the folder given to `nexus-runtime serve --models-dir`).
- **Format:** JSON object; unknown keys are refused (`deny_unknown_fields`); at most 64 KiB.
- **Written by:** `POST /v1/nexus/direct-load` (management token, local origin), which the desktop calls from
  Chat (Model files switch) and Runtime › Model formats. The desktop first asks and lists every value that changes, each
  new folder, and whether the check of Ollama files is switched off. Written to a temporary file, then renamed.
- **Read by:** `GET /v1/nexus/direct-load`. It answers the full folder paths, so it needs the management token when one is
  set, and it refuses other web pages (CWE-200, CWE-306).
- **Load order (later wins):** built-in defaults → `NEXUS_DIRECT_LOAD`, `NEXUS_DIRECT_TRANSCODE`,
  `NEXUS_DIRECT_MAX_RAM_MB` → this file (read when the server starts) → `POST /v1/nexus/direct-load` (applies at once).
  The CLI (`nexus-runtime run`) uses defaults and the environment only.
- **Reload:** a change through the route applies to the next model load; engines already loaded stay loaded until
  the server restarts. A malformed file is reported on stderr and ignored (defaults and environment stay in force).

| Key | Type | Default | Allowed | Required | Description | Security impact |
|---|---|---|---|---|---|---|
| `enabled` | bool | `true` | | no | Load GGUF / safetensors / Ollama / LM Studio models directly. `false`: only `.nexus` / `.nxm` are listed and loaded. | Decides which local files the server opens. Off is the most restrictive. |
| `transcode` | string | `"q8_0"` | `q8_0`, `q4_0`, `f16` | no | Encoding for tensors that are not used as stored. F32, F16, Q8_0 and Q4_0 are always used as stored; so are all block types of a `Q2_K` file on a CPU with AVX2, and of a file whose copy does not fit in memory (both since 2026-12-22, [`NEXUS_LOWBIT_NATIVE`](environment-variables.md)). | Accuracy versus RAM; no security effect beyond memory use. |
| `max_transcoded_mb` | integer or null | `null` | 1 .. any | no | Most RAM that the transcoded tensors of one model may take. A GGUF that would need more runs on its stored blocks instead (`BML-12`, since 2026-12-22); a load that still needs more, because its types have no kernel or a switch asks for the copy, is refused. `null`: the installed memory less one eighth less 2 GiB decides about running on stored blocks, and nothing is refused; in a Linux container or service [its own limit](../features/memory-limits.md) counts instead of the installed memory (`BML-15`). | Recommended on shared machines and in containers with a memory limit: bounds memory use (CWE-400). |
| `ollama` | bool | `true` | | no | List installed Ollama models. | Reads the Ollama models folder of this user. |
| `lmstudio` | bool | `true` | | no | List LM Studio models. | Reads the LM Studio folder of this user. |
| `verify_ollama_digest` | bool | `false` | | no | Check an Ollama blob against its sha256 name before loading (reads the file once). | Recommended `true` where other users can write the Ollama folder (NIST SI-7). |
| `identity` | string | `"off"` | `off`, `digest`, `verify` | no | NFL-6 identity of GGUF / safetensors models. `digest`: the files' SHA-256, computed on the first load and cached in `<models_dir>/.direct-digests.json` by size + modification time, recorded as the model's source digest (stable base id for adapters, shown by `/api/show`). `verify`: every load re-reads the files and compares them with the pin `<model file>.sha256` (`sha256sum` output or a bare digest); no pin or a mismatch refuses the load. | `verify` is the integrity control (NIST SI-7, fail closed); `digest` only identifies (its cache trusts size + mtime). Both read the whole model once per load (`verify`) or per file change (`digest`). |
| `extra_dirs` | array of strings | `[]` | at most 8 absolute folders on this computer, without `..`; no network folders | no | More folders with models. Their models are listed as `dir--<name>`. Folders from `NEXUS_DIRECT_DIRS` count first; both together at most 8. A folder that does not exist is skipped. A network folder (`\\host\share`, `//host/share`) is refused; one that is already in the file is ignored with a warning. | Adds folders whose model files the server may open. Every entry must resolve inside its own folder (CWE-22, CWE-59). On Windows, opening a network folder can send this user's sign-in data to that computer, which is why none is accepted (CWE-918). Name only folders that other users cannot write to. |

No key holds a secret. The management token is never stored here (`NEXUS_MANAGEMENT_TOKEN`).

## Environment variables

| Variable | Effect |
|---|---|
| `NEXUS_DIRECT_LOAD` | `0`, `off`, `false`, `no` turn direct loading off; anything else on. |
| `NEXUS_DIRECT_TRANSCODE` | `q8_0`, `q4_0` or `f16`; an invalid value is ignored with a warning. |
| `NEXUS_DIRECT_MAX_RAM_MB` | Positive whole number of MiB, or a size with its unit such as `2GiB` (`max_transcoded_mb`); an invalid value is ignored with a warning. |
| `NEXUS_DIRECT_IDENTITY` | `off`, `digest` or `verify` (NFL-6); an invalid value is ignored with a warning. |
| `NEXUS_DIRECT_DIRS` | Up to 8 more model folders (`:` between them on Linux and macOS, `;` on Windows); added to `extra_dirs`. A network folder named here is used, so name only one that you trust. |
| `OLLAMA_MODELS`, `LMSTUDIO_MODELS` | Where the Ollama and LM Studio models are (existing variables, read by the listings). |

## Annotated example

```json
{
  "enabled": true,
  "transcode": "q8_0",
  "max_transcoded_mb": 8192,
  "ollama": true,
  "lmstudio": false,
  "verify_ollama_digest": true,
  "identity": "digest",
  "extra_dirs": ["/data/models"]
}
```

- `enabled`: direct loading on.
- `transcode`: tensors that are not used as stored, such as those of a Q4_K_M file, become Q8_0 in RAM.
- `max_transcoded_mb`: models that would need more than 8 GiB for that run on their stored blocks, or are refused if their
  types have no kernel.
- `ollama` / `lmstudio`: list Ollama models, not LM Studio ones.
- `verify_ollama_digest`: check each Ollama file before it is used.
- `identity`: fingerprint GGUF / safetensors models once and remember the sha256 until the file changes.
- `extra_dirs`: also list the models in `/data/models`, as `dir--<name>`.
