# `scripts/research/uix25_studio_models_build.py`: build the list of Studio models (`UIX-25`)

**Purpose:** writes `claude-rust/core/model-shelf/studio-models.json` ([page](../files/studio-models.md)) from the reviewed
`ENTRIES` in the script and the pins in `scripts/real/models.lock.json`, and prints its SHA-256 for `STUDIO_MODELS_SHA256` in
`claude-rust/core/src/hub_studio.rs`.

**Synopsis:** `python3 -I scripts/research/uix25_studio_models_build.py [--out PATH]`

**Privileges:** none. It reads small files from `huggingface.co` over https, with no token.

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--out PATH` | path | `claude-rust/core/model-shelf/studio-models.json` | Where to write the list |
| `-h`, `--help` | | | Shows the usage |

**Environment variables:** only the standard `HTTPS_PROXY` and certificate settings of Python.

**Exit codes:** 0 written; 1 when a file does not match its pin or a licence is not on the list. Then nothing is written.

**Output:** the JSON file, and its SHA-256 on stdout.

**Security:** certificates are always checked (CWE-295). A file is hashed only after it matched its pinned Git id and size, and is
limited to 16 MiB (CWE-494, CWE-400). Nothing that is fetched is run or kept. No flag turns a check off.

**Examples:**
- Build in place: `python3 -I scripts/research/uix25_studio_models_build.py`
- Compare first: `python3 -I scripts/research/uix25_studio_models_build.py --out /tmp/list.json && diff /tmp/list.json claude-rust/core/model-shelf/studio-models.json`
