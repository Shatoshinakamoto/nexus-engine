# `scripts/upstream/artex_upstream.py` - track the ARTEX upstream (isolated AGPL-3.0)

**Purpose.** Keeps the pin in [`third_party/artex.UPSTREAM.json`](../../third_party/artex.UPSTREAM.json) honest for
the isolated, arm's-length [ARTEX](https://github.com/jiwoochris/artex-global) (AGPL-3.0) integration: it compares
the pinned commit with upstream `main`, lists new commits, and verifies the `LICENSE` SHA-256 on every run. It
**never copies ARTEX code into NEXUS** — porting ARTEX source is out of scope by policy (it would relicense NEXUS).
Boundary: [`features/artex-isolated-agpl.md`](../features/artex-isolated-agpl.md). Plan:
[`roadmap/ARTEX-INTEGRATION-PLAN.md`](../roadmap/ARTEX-INTEGRATION-PLAN.md) (`ARX-11`).

**Privileges:** normal user; needs outbound HTTPS to github.com. No credentials are used.
**Dependencies:** Python 3.10+ standard library, `git` 2.20+ (partial clone).

**Synopsis.**

```
python3 -I scripts/upstream/artex_upstream.py [--json] status
python3 -I scripts/upstream/artex_upstream.py [--json] pin [--commit SHA40]
```

## Subcommands and options

| Subcommand | Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|---|
| `status` | (none) | | | | Blob-less read-only clone of upstream `main` into a fresh temp folder; lists commits since the pin (capped at 50); compares `LICENSE` with the recorded SHA-256. Changes no files. |
| `status` | `--json` | flag | off | | Prints the report as JSON (`pinned_commit`, `upstream_head`, `up_to_date`, `new_commit_count`, `new_commits`, `licence_recorded_sha256`, `licence_upstream_sha256`, `licence_changed`). |
| `pin` | (none) | | | | Moves the pin to upstream `main` HEAD **after** checking the LICENSE hash still matches; rewrites `commit`, `commit_date`, `checked_on`, `licence_files.LICENSE`. Run only after a person reviewed `status`. |
| `pin` | `--commit` | 40-hex | upstream HEAD | `^[0-9a-f]{40}$` | Pins this reviewed commit instead. |

`--json` is a global flag and goes before the subcommand.

**Security implications.** The upstream URL is a **constant** (never input; CWE-918/CWE-20). `git` runs as an
argument vector with **no shell**, no prompts and an empty credential helper; TLS verification stays on (NIST SC-8).
Untrusted commit subjects are printed with control characters removed (CWE-117). `pin` **refuses** when the LICENSE
changed (exit 3): a person must review the new AGPL terms and update `third_party/licenses/artex-AGPL-3.0.txt`,
`CREDITS.md`/`NOTICE` and `licence_files` by hand first (NIST CM-3). Temp clones go to a fresh `mkdtemp` directory
removed afterwards (CWE-377). The tool never copies upstream code, commits or pushes.

**Environment variables read.** None of its own (git's own proxy and CA settings apply).

**Exit codes.** 0 up to date / pinned; 1 upstream has new commits (`status`); 2 usage or environment error (clone
failed, bad `--commit`, LICENSE missing at target); 3 the LICENSE file changed upstream.

## Examples

```sh
# Basic: is there anything new upstream, and is the licence unchanged?
python3 -I scripts/upstream/artex_upstream.py status

# Machine-readable, for a scheduled check:
python3 -I scripts/upstream/artex_upstream.py --json status

# After reviewing a new commit that did NOT change the licence, move the pin:
python3 -I scripts/upstream/artex_upstream.py pin --commit 06b36d7219244c5e2b6467394f60eca160c785cf
```

## Tests

`scripts/upstream/test_artex_upstream.py` — run `python3 scripts/upstream/test_artex_upstream.py -v` (uses a local
throw-away git repo; no network).
