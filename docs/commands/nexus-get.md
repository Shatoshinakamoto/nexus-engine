# `nexus get` — search and download a model into the NEXUS library (NTI-129)

**Purpose.** The terminal counterpart of Models › Discover (and of LM Studio's documented `lms get`): search for a
model or name one, pick a download option, confirm, and download it into the NEXUS library with the same checks as
the window. Code: `claude-rust/core/src/model_get.rs` (command), `claude-rust/core/src/model_resolve.rs` (source
side shared with Discover), `claude-rust/core/src/hub_downloads.rs` (downloads).

**Synopsis.**

```
nexus get TARGET [--source hf|modelscope|ollama|docker|civitai] [--quant NAME] [--revision REV] [--list] [--mature] [--yes] [--library DIR]
```

**Privileges.** Normal user. Writes only under `~/.cache/nexus/models/` (Windows: `%USERPROFILE%\.cache\nexus\models\`).

## TARGET

| Form | Meaning |
|---|---|
| words (`qwen coder`) | Search (Hugging Face unless `--source`). With a terminal, asks for a row number; without one, prints the rows and stops. |
| `owner/model` | A Hugging Face repository. `owner/model@Q4_K_M` picks that option. |
| `modelscope:owner/model` | A ModelScope repository (revision `master` by default). |
| `ollama:name[:tag]` | Pull by name from the Ollama registry (ollama.com is never searched: its terms). |
| `docker:ai/name[:tag]` | A Docker Hub `ai/` model; the tag is the option. |
| `civitai:<model id>` | A Civitai image model (safetensors only). |
| `https://...` | An address on huggingface.co (repository or file), modelscope.cn, ollama.com, hub.docker.com or civitai.com. `http://` and other hosts are refused. |

## Options

| Option | Type | Default | Description |
|---|---|---|---|
| `--source S` | `hf`, `modelscope`, `ollama`, `docker`, `civitai` | `hf` | Source for words and bare names. Must agree with a prefix. |
| `--quant NAME` | text | recommended option | Option by id or label (case-insensitive), a file path, or a unique part of a label. |
| `--revision REV` | revision | `main` (`master` on ModelScope) | Branch, tag or commit (checked like Discover). |
| `--list` | flag | off | Print the options with size and fit badge, download nothing. |
| `--mature` | flag | off | Include mature (18+) Civitai models for this run (owner decision D10). Content sexualising minors, models marked `minor` or `poi`, and young-people words on mature models stay hidden. |
| `--library DIR` | absolute folder | `NEXUS_LIBRARY_DIR`, else `~/.cache/nexus/models` | Model library folder, for example on another drive (same rules as the desktop's Model downloads folder: absolute, no `..`, no hidden characters; a bad value exits 2 before any request). |
| `-y`, `--yes` | flag | off | Download without asking. **Needed when there is no terminal.** Skips the only confirmation: use it in scripts you trust. |
| `-h`, `--help` | flag | | Help. |

## How it works and how it is secure

1. The target is parsed by the same allow-list parsers as Discover (repository pattern, per-source address
   parsers, revision/tag checks); anything else exits 2 (CWE-20, CWE-22).
2. Options come from a fresh source answer through `model_resolve` (per-source host allow-list checked before every
   request, no redirects, size caps; CWE-918, CWE-400). Pickle options are refused (CWE-502); gated repositories are
   refused (no credentials are handled).
3. A summary names the source, repository, option, every file with size and SHA-256, and the folder, then asks
   `Download? [y/N]`. No terminal and no `--yes` → nothing is downloaded, exit 1 (fail closed, NIST AC-3).
4. Downloads use the desktop's manager: every redirect hop checked against the source's hosts, exact size,
   SHA-256 before a file is kept (NIST SI-7), resumable partial files.
5. Source text printed to the terminal has control characters removed and is length-capped (CWE-150).

## Environment, exit codes, output

- Reads `HOME` (Windows `USERPROFILE`) and the usual proxy variables (`HTTPS_PROXY`).
- `HF_ENDPOINT` (NTI-126, the Hugging Face tools' convention): an https base of a Hugging Face mirror or compatible
  hub, for example `https://hf-mirror.com` or a self-hosted hub (`https://hub.example.org/hf`). Searches, model
  details and files that have a SHA-256 go there; the file list with the hashes and small files without a hash
  (config, tokenizer, chat template) still come from huggingface.co, so a mirror can only serve the Hub's exact
  bytes. The tool prints `Hugging Face through the mirror <base>`. Refused (and the real Hub used, with
  `HF_ENDPOINT ignored: ...`): http, IP literals, `localhost`/`.local`/`.internal`/one-label names, other ports
  than 443, user info, `?`/`#`, huggingface.co itself and LM Studio's proxy (`lmstudio.ai`). Right before each
  mirror request every address the name resolves to must be public (CWE-918).
- `NEXUS_HF_MIRROR_HASHES=mirror` (only with `HF_ENDPOINT`): trust the mirror's own file list for the hashes and
  the small files too, for places where huggingface.co cannot be reached. **Security:** the mirror then decides
  which bytes are "right"; use only a mirror you trust.
- Exit `0` downloaded / listed / search printed, `1` refused or failed, `2` usage error.
- Progress on stderr; the summary and the final paths with SHA-256 on stdout.

## Examples

```
# Basic: the recommended option of a repository
nexus get nomic-ai/nomic-embed-text-v1.5-GGUF
# One quant, no question (scripts)
nexus get nomic-ai/nomic-embed-text-v1.5-GGUF@Q2_K --yes
# See the options first
nexus get bartowski/Qwen2.5-0.5B-Instruct-GGUF --list
# Search, then pick a row number
nexus get qwen coder gguf
# Other sources
nexus get ollama:all-minilm:22m
nexus get docker:ai/smollm2:360M-Q4_K_M
nexus get modelscope:Qwen/Qwen2.5-0.5B-Instruct-GGUF --quant q4_k_m
nexus get https://civitai.com/models/83761
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `no terminal to ask; pass --yes` | Running from a script or pipe: add `--yes` after checking the target with `--list`. |
| `This repository is gated or private` | NEXUS opens public repositories only; check the name (a missing repository also answers 401 on Hugging Face). |
| `... matches several options` | Give the full label from `--list` (for example `Q4_K_M`, not `Q4`). |
| `did not match the SHA-256 ...` | The file was damaged or swapped in transit and was deleted; run the command again. |

## Test evidence

- Gate script `scripts/research/nti129_get_gate.py` (HF Q2_K and Ollama all-minilm:22m downloads with digest checks,
  no-terminal refusal, word search, bad targets exit 2).
- HistoryTest runs: `HistoryTest/runs/2026-12-13_084218Z_nti129-get-gate_96eaf92` (pass),
  `HistoryTest/runs/2026-12-13_084226Z_nti122-real-civitai_96eaf92` (pass; switch off keeps 0/50 adult rows, switch on
  keeps adult rows with no `minor`/`poi`/child word), `HistoryTest/runs/2026-12-13_084234Z_claude-rust-core_96eaf92`,
  `HistoryTest/runs/2026-12-13_084322Z_claude-rust-parity_96eaf92`, `HistoryTest/runs/2026-12-13_084324Z_claude-ui_96eaf92`.
