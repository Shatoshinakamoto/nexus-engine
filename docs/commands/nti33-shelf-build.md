# `scripts/research/nti33_shelf_build.py` — build the model shelf (`NTI-33`)

**Purpose:** writes `claude-rust/core/model-shelf/model-shelf.json` (see [model shelf](../files/model-shelf.md)) from
the reviewed `ENTRIES` list and prints its SHA-256 for `MODEL_SHELF_SHA256` in `claude-rust/core/src/hub_shelf.rs`.

**Synopsis:** `python3 scripts/research/nti33_shelf_build.py [--out PATH]`

**Privileges:** none (normal user). Network: https GETs to `huggingface.co` only, no token, nothing personal sent.

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--out PATH` | path | `claude-rust/core/model-shelf/model-shelf.json` | Where to write the JSON. |
| `-h`, `--help` | — | — | Shows usage. |

**Environment variables:** standard `HTTPS_PROXY` / CA settings of Python's `urllib` only.

**Exit codes:** 0 written; 1 when a repository is gated, has a licence other than Apache-2.0/MIT, or a file is
missing (message on stderr); an `AssertionError` (exit 1) when a commit, LFS SHA-256 or name fails its pattern.
Nothing is written in those cases.

**Output:** the JSON file (each repository pinned to its commit at build time); on stdout the file's SHA-256.

**Security:** urllib default certificate checks (CWE-295); answers type-checked; repo and file names matched
against the app's allow-list patterns (CWE-20, CWE-22); no flag disables any check.

**Examples:**
- Rebuild in place: `python3 scripts/research/nti33_shelf_build.py`
- Write elsewhere to compare: `python3 scripts/research/nti33_shelf_build.py --out /tmp/shelf.json && diff /tmp/shelf.json claude-rust/core/model-shelf/model-shelf.json`
