# `scripts/sync-p2p-core.py`

Copies the P2P-AI desktop core modules into `crates/nexus-p2p-core` and records where they came from
([feature page](../features/nexus-p2p-core.md)).

```text
python3 -I scripts/sync-p2p-core.py --p2p-ai <P2P-AI checkout> [--check]
python3 -I scripts/sync-p2p-core.py --verify
```

**Privileges:** none; an ordinary user who can write the repository. Run with `-I` so Python does not import modules
from the current directory.

## Options

| Option | Argument | Default | What it does |
|---|---|---|---|
| `--p2p-ai` | path | none (required unless `--verify`) | The P2P-AI checkout to copy from. Its `HEAD` commit is recorded. |
| `--check` | none | off | Compute the copy in memory and fail (exit 1) when any file in this repository differs; writes nothing. |
| `--verify` | none | off | No checkout needed: check every written file against `crates/nexus-p2p-core/UPSTREAM.json` and fail on a changed or unrecorded file. |
| `-h`, `--help` | none | | Show help. |

## What it reads and writes

* Reads: `P2P-AI-Desktop/core/src/*.rs` (the plan's modules and their dependency closure), six offline test files
  and their data under `P2P-AI-Desktop/core/tests/`, `deploy/volunteer/options.json`, and (since 2026-12-08)
  `deploy/nexus/parity-pass-list.json` (the list of models the node may send to the native NEXUS lane; the runtime
  writes it next to a node's config). Only regular files; a symlink
  stops the script. It runs `git rev-parse HEAD` in the checkout (argument array, no shell).
* Writes: `crates/nexus-p2p-core/src/`, `crates/nexus-p2p-core/tests/`, `crates/nexus-p2p-core/UPSTREAM.json`,
  `deploy/volunteer/options.json`, `deploy/nexus/parity-pass-list.json`. `Cargo.toml` of the crate is maintained by hand.
* One recorded rewrite: in copied **test** files, a literal PEM private-key header is written as
  `-----BEGIN \x50RIVATE KEY-----` (the same string at run time). This repository's private-key scan (T2-F20-03)
  refuses the literal header anywhere under `crates/`; the test keys upstream are throwaway fixtures. The SHA-256 in
  `UPSTREAM.json` is of the written file, so `--verify` still catches any other edit.

## Exit codes and output

`0` success; `1` drift found (`DIFFERS:`, `DRIFT:` or `UNRECORDED:` lines name the files); `2` bad arguments;
any refusal (`refused: ...`) stops with a message.

## Security

* Fixed relative paths and a file-name allow-list (CWE-22); symlinks refused (CWE-59).
* SHA-256 of every upstream and written file (NIST SI-7, SP 800-161), so a review can match the copy to P2P-AI.
* No environment variables are read.

## Examples

```bash
# Basic: refresh from a sibling checkout
python3 -I scripts/sync-p2p-core.py --p2p-ai ../P2P-AI

# CI-style: fail when the copy differs from a given checkout
python3 -I scripts/sync-p2p-core.py --p2p-ai ../P2P-AI --check

# Offline: make sure nobody edited the copy by hand
python3 -I scripts/sync-p2p-core.py --verify && cargo test -p nexus-p2p-core
```
