# `agency_agents_sync.py` — keep the pinned agent roster in step with upstream (`NTI-12`)

[`scripts/vendor/agency_agents_sync.py`](../../scripts/vendor/agency_agents_sync.py) maintains NEXUS's pinned copy of
the [agency-agents](https://github.com/msitarzewski/agency-agents) roster (MIT) in `third_party/agency-agents/`,
pinned in `third_party/agency-agents.UPSTREAM.json`. The roster is imported as data by
`nexus-catdb roles import` ([agent roster](../features/agent-roster.md)).

## Synopsis

```
python3 -I scripts/vendor/agency_agents_sync.py status
python3 -I scripts/vendor/agency_agents_sync.py apply [--ref REF]
python3 -I scripts/vendor/agency_agents_sync.py verify
```

Privileges: an ordinary user (it writes only inside the checkout and a temporary folder). Never run it as root.
`-I` (isolated mode) keeps Python from importing modules from the current folder or user site.

## Sub-commands and options

| Sub-command / option | Argument | Default | What it does | Security notes |
|---|---|---|---|---|
| `status` | — | — | Prints the pinned commit and upstream HEAD. Changes nothing. | Read-only `git ls-remote`; no credentials (`GIT_TERMINAL_PROMPT=0`). |
| `apply` | — | — | Downloads one upstream commit, copies only the allow-listed files (below), writes the SHA-256 manifest and pin, replaces `third_party/agency-agents/`, and lists every added, removed and changed file. **Never commits.** | Review the printed list and `git diff` before committing, then re-run `nexus-catdb roles import` and read the `flagged` list. Any refused file leaves the old copy untouched. |
| `apply --ref REF` | commit hash, tag or branch | `HEAD` | Which upstream commit to vendor. | Allow-listed pattern `^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$`, `..` refused (CWE-20/CWE-88). Prefer a full commit hash for reproducible pins. |
| `verify` | — | — | Re-hashes every vendored file against the manifest; lists mismatches, additions and removals. | Detects hand edits and tampering (NIST SI-7). |

What is copied (allow-list, not deny-list): `LICENSE`, `divisions.json`, and `<division>/**/*.md` (up to 4 folders
deep) for each division named in upstream's `divisions.json`; since 2026-12-12 (`NTI-55`) also the playbook text:
`strategy/**/*.md` (at most 2 folders deep), `strategy/runbooks.json` and `examples/*.md`, read by the runbook team
templates. Upstream's README, installers, scripts, CI files and `integrations/` are **not** copied: NEXUS never runs
upstream code, and nothing copied is executable.

What is refused (the whole `apply` stops and nothing changes): absolute or `..` paths, links, devices, a missing or
malformed `divisions.json`, division names that are not `[a-z0-9-]{1,96}`, an archive over 64 MiB or with more than
5,000 files, any copied file over 256 KiB, Markdown that is not UTF-8, and Markdown that contains bidirectional
override/isolate characters (U+202A–U+202E, U+2066–U+2069) or Unicode tag characters (U+E0000–U+E007F). Emoji
joiners and variation selectors stay allowed.

Constants (in the script, reviewed like code): `UPSTREAM_URL` (`https://github.com/msitarzewski/agency-agents`),
`TOP_FILES`, the size caps, `REF_RE`, `DIVISION_RE`, `HIDDEN_RE`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | `status`: up to date; `apply`/`verify`: success |
| 1 | `status`: behind upstream; `verify`: mismatch |
| 2 | usage, environment or content error (bad ref, clone failed, upstream unreachable, refused file, nothing vendored) |

## Environment

No variables are required. `git` follows the session's normal proxy and CA settings; TLS verification is never
turned off.

## Output

Plain text on stdout: the vendored commit and date, counts of added/removed/changed files, then one line per file
(`+`, `-`, `~`). Errors go to stderr. The pin file is JSON with keys `upstream`, `commit`, `commit_date`, `licence`,
`included`, `synced_at` and `files` (path → SHA-256).

## Examples

```sh
# Basic: is the pinned roster behind upstream?
python3 -I scripts/vendor/agency_agents_sync.py status

# Common: check nobody edited the vendored files
python3 -I scripts/vendor/agency_agents_sync.py verify

# Advanced: update, re-import, read the flags, review, commit
python3 -I scripts/vendor/agency_agents_sync.py apply
nexus-catdb --db /tmp/roles.catdb roles import --from third_party/agency-agents --upstream "agency-agents@$(
  python3 -I -c 'import json;print(json.load(open("third_party/agency-agents.UPSTREAM.json"))["commit"][:7])')"
cargo test -p nexus-catdb --test nti12_roster
git diff --stat -- third_party/
```

Tests for the script itself: `python3 -I -m unittest discover -s scripts/vendor -p 'test_*.py'`
(`scripts/vendor/test_agency_agents_sync.py`, no network). Archive each run with
`scripts/history_test.py run --area roster ...`.

## Related

- [features/agent-roster.md](../features/agent-roster.md)
- [commands/nexus-catdb.md](nexus-catdb.md) (`roles import`, `roles pick`, `roles eval`)
- [commands/fast-anything-sync.md](fast-anything-sync.md) (the same pin-and-verify pattern for the fast-anything fork)
