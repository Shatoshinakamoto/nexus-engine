# `scripts/upstream/basalt_upstream.py` - track the Basalt upstream (BSL plan)

**Purpose.** Checks [Basalt](https://github.com/jesdga95/basalt) `main` for new commits since the pinned commit in
[`third_party/basalt.UPSTREAM.json`](../files/basalt-upstream-pin.md), grouped by the `BSL` item each one touches, so new
upstream speed work can be found and taken later. Plan: [`roadmap/BASALT-OPTIMIZATIONS-PLAN.md`](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md).
**Privileges:** normal user; needs outbound HTTPS to github.com. No credentials are used.
**Dependencies:** Python 3.10+ standard library, `git` 2.20+ (partial clone).

**Synopsis.**

```
python3 -I scripts/upstream/basalt_upstream.py status [--json]
python3 -I scripts/upstream/basalt_upstream.py pin [--commit SHA40]
```

## Subcommands and options

| Subcommand | Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|---|
| `status` | (none) | | | | Blobless clone of upstream `main` into a fresh temp folder, then for each `BSL` item lists the commits since the pin that changed its watched paths; lists added or changed release notes under `docs/changelog/`; compares `LICENSE` and `THIRD_PARTY_LICENSES` with the recorded SHA-256. Changes no files. |
| `status` | `--json` | flag | off | | Prints the report as JSON (`pinned`, `head`, `head_date`, `behind`, `items`, `release_notes`, `licence_changes`). |
| `pin` | (none) | | | | Moves the pin to upstream `main` HEAD after checking the licence files still match; rewrites `commit`, `commit_date`, `checked_on`. Run it only after a person reviewed the `status` report. |
| `pin` | `--commit` | 40-hex | upstream HEAD | `^[0-9a-f]{40}$` | Pins this reviewed commit instead (must be on upstream `main`). |

**Security implications.** The upstream URL is a constant (never input). `git` runs as an argument vector with no
shell, no prompts and an empty credential helper; TLS verification stays on. Commit subjects are untrusted and are
printed with control characters removed. `pin` refuses when a licence file changed (exit 3): review the new licence,
update `CREDITS.md` / `NOTICE` and `licence_files` by hand first. The tool never copies upstream code, commits or
pushes.

**Environment variables read.** None of its own (git's own proxy and CA settings apply).

**Exit codes.** 0 up to date / pinned; 1 upstream has new commits (`status`); 2 usage or environment error (clone
failed, bad `--commit`, pinned commit gone from upstream history); 3 a licence file changed.

## Examples

```sh
# Basic: is there anything new upstream?
python3 -I scripts/upstream/basalt_upstream.py status

# Common: JSON for a script or a thread note
python3 -I scripts/upstream/basalt_upstream.py status --json > /tmp/basalt-status.json

# Advanced: after reviewing, move the pin to a specific commit
python3 -I scripts/upstream/basalt_upstream.py pin --commit 2b9ba7fdab2bb7a40b72f200caa8006355ed7b76
```

Tests (local throw-away repository, no network): `python3 -I -m unittest discover -s scripts/upstream`.
