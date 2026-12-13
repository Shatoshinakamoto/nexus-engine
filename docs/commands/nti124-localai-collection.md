# `scripts/research/nti124_localai_collection.py` — build the LocalAI gallery collection (`NTI-124`)

**Purpose:** reads LocalAI's model gallery at one pinned commit, keeps the entries NEXUS can load and verify, checks
every file against Hugging Face, and writes `claude-rust/core/model-shelf/localai-collection.json` (see
[LocalAI gallery collection](../files/localai-collection.md)); prints the file's SHA-256 for
`LOCALAI_COLLECTION_SHA256` in `claude-rust/core/src/collections.rs`.

**Synopsis:** `python3 -I scripts/research/nti124_localai_collection.py [--commit SHA] [--cache PATH] [--pause S] [--out PATH] [--limit N]`

**Privileges:** none (normal user). Network: https GETs to `raw.githubusercontent.com` (the gallery file) and
`huggingface.co` (public model API) only; no token, nothing personal sent.

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--commit SHA` | 40 hex | `35147a67ea05977223ff045626550c1cf8d4b78d` (LocalAI master, 2026-12-13) | Gallery commit to read. |
| `--cache PATH` | path | `/tmp/nti124-hf-cache.json` | Cache of Hugging Face answers, so a stopped run resumes without asking again. |
| `--pause S` | seconds | `0.35` | Wait between Hugging Face requests (the anonymous API answers HTTP 429 when asked too fast; 429 is retried with a growing wait). |
| `--out PATH` | path | `claude-rust/core/model-shelf/localai-collection.json` | Where to write the JSON. |
| `--limit N` | integer | `0` (all) | Read only the first N gallery entries (for testing). |
| `-h`, `--help` | — | — | Shows usage. |

**Environment variables:** standard `HTTPS_PROXY` / CA settings of Python's `urllib` only.

**Dependencies:** Python 3 standard library and PyYAML 6 (`yaml.safe_load` only).

**Exit codes:** 0 written; 2 when `--commit` is not 40 hex; non-zero with a message when the gallery cannot be read
or is not a list.

**Output:** the JSON file; on stdout progress lines, a JSON summary (`gallery_entries`, `kept`, `skipped` by reason)
and `LOCALAI_COLLECTION_SHA256 <hex>`.

**Security:** YAML read with `safe_load` (no object construction, CWE-502); only the two fixed https hosts are
asked (CWE-918); urllib default certificate checks (CWE-295); paths matched against the app's patterns (CWE-22);
descriptions reduced to capped plain text; no flag disables a check. The shell re-checks every entry on load.

**Examples:**
- Rebuild in place: `python3 -I scripts/research/nti124_localai_collection.py`
- Try a newer gallery into a scratch file: `python3 -I scripts/research/nti124_localai_collection.py --commit <sha> --out /tmp/c.json`
- Quick check of the rules on 80 entries: `python3 -I scripts/research/nti124_localai_collection.py --limit 80 --out /tmp/t.json`
