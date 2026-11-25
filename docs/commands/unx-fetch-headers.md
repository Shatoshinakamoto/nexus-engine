# `scripts/unx-fetch-headers.py` - header-only fixtures for the structural fingerprints

**Purpose.** Builds the real-file fixtures that confirm the structural fingerprints of the universal `.nxm` plan (`UNX-DET-03`, page 04 section 5). For each pinned public model file in its `SOURCES` table, it downloads **only the header**, never the weights, and writes the tensor names, dtypes and shapes to `tests/fixtures/unx-headers/<id>.json`. For safetensors files that is the 8-byte length plus the JSON header. For GGUF files it is the key-value section and the tensor descriptors. It also writes `SOURCES.json`, the manifest of what was fetched. Added 2026-11-25. Product code never runs it; the Rust tests read its output.

**Synopsis.**

```
python3 -I scripts/unx-fetch-headers.py [--only ID] [--dry-run]
```

**Privileges.** An ordinary user. It needs outbound HTTPS to `huggingface.co` and write access to `tests/fixtures/unx-headers/`. It uses only the Python 3 standard library.

## Arguments and options

| Option | Type, default | What it does |
|---|---|---|
| `--only ID` | string, none | Fetch one fixture id from `SOURCES` (for example `sd15-vae`). `SOURCES.json` is not rewritten. |
| `--dry-run` | flag, off | Print what would be fetched, and fetch nothing. |
| `-h`, `--help` | flag | Show usage. |

**Environment variables.** None of its own. The standard proxy and certificate variables (`HTTPS_PROXY`, `SSL_CERT_FILE`) are honoured by Python's `urllib`. Certificate verification is never turned off.

## Output and exit codes

One line per fixture (`ok   <id>: N tensors, header B bytes` or `FAIL <id>: ...`), then `passed N, failed M`. The exit code is 0 when everything was fetched, and 1 when any fixture failed.

Fixture format: `source` (id, repository, revision, path, licence, purpose), `format` (`safetensors` or `gguf`), `header_bytes`, `header_sha256` (of the raw header bytes), `metadata_keys` (names only), `metadata` (only `format`, or for GGUF `general.architecture` and `general.file_type`), `token_count` (GGUF vocabulary size), and `tensors` (`name: [dtype, shape]`, outermost dimension first, with GGUF shapes reversed to match).

## Security

| Concern | Control |
|---|---|
| A fixture changing silently | Revisions are pinned commit SHAs, and the header SHA-256 is recorded. A re-run that changes a fixture shows up in `git diff` (SLSA source integrity, NIST SP 800-161). |
| Huge or hostile headers | Caps are decided before reading: safetensors headers over 16 MiB and GGUF prefixes over 64 MiB are refused, GGUF counts and dimensions are capped, the read never exceeds the requested range, and duplicate JSON keys are refused (CWE-400, CWE-770, CWE-436). |
| Code execution | Only headers are parsed, as data. No pickle, no weights, no templates (`UNX-SR-01`). |
| Local paths or captions from trainer metadata | Metadata values are dropped and only key names are kept (CWE-200, `UNX-SR-11`). |
| SSRF or path traversal | URLs are built only for `https://huggingface.co` from the fixed table, and output names come from the table, not the network (CWE-918, CWE-22). |
| TLS | Verification stays on. The default context uses the system or proxy CA bundle. |

## Examples

```
# See what would be fetched
python3 -I scripts/unx-fetch-headers.py --dry-run

# Refresh everything (about 7 MB of header downloads), then review the diff
python3 -I scripts/unx-fetch-headers.py && git diff --stat tests/fixtures/unx-headers

# Refresh one fixture after adding it to SOURCES
python3 -I scripts/unx-fetch-headers.py --only controlnet-sd15-canny
```

Record a refresh with the test recorder, as was done for [`2026-11-25_004449Z_unx-fixtures_3b77f16`](../../HistoryTest/runs/2026-11-25_004449Z_unx-fixtures_3b77f16/RUN.md):

```
python3 scripts/history_test.py run --area unx-fixtures --kind other -- python3 -I scripts/unx-fetch-headers.py
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `FAIL <id>: HTTPError: HTTP Error 401` or `403` | The repository is gated or private. Choose a public, non-gated source (this is why FLUX.1 is not in the set). |
| `FAIL <id>: ... over the cap` | The header is larger than the cap. Choose a smaller file, or raise the cap in a reviewed change. |
| A fixture changed after a re-run | The pinned revision cannot change, so the file at that revision was rewritten upstream or the script changed. Review the diff before committing. |
