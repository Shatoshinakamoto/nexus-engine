# `third_party/basalt.UPSTREAM.json` - Basalt upstream pin

**What it is.** The tracking record for the [Basalt optimizations plan](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md): which
upstream commit NEXUS last reviewed, the licence file hashes at that commit, which upstream paths each `BSL` item
watches, and what NEXUS has taken. Read by [`scripts/upstream/basalt_upstream.py`](../commands/basalt-upstream.md).
Nothing in the product reads it. JSON has no comments, so the keys are documented here.

| Key | Type | Meaning |
|---|---|---|
| `schema` | string | `nexus-upstream-pin/v1` |
| `name`, `repository`, `branch` | string | `basalt`, its GitHub URL, `main` (the script itself uses a constant URL) |
| `licence`, `copyright` | string | `MIT`, `Copyright (c) 2026 Jesús Gulfo` |
| `commit`, `commit_date` | string | Last reviewed upstream commit (40-hex) and its commit time |
| `checked_on` | date | When a person last reviewed upstream |
| `licence_files` | object | SHA-256 of `LICENSE` and `THIRD_PARTY_LICENSES` at `commit`; a change stops `pin` |
| `plan` | path | The plan file |
| `watch` | object | `BSL-n` -> upstream paths (file or folder prefix) whose commits `status` reports for that item |
| `release_notes` | path | Upstream release-notes folder |
| `taken` | list | One entry per port: `{ "id", "upstream_commit", "upstream_files", "nexus_files", "licence", "date" }`. Empty on 2026-12-12 (plan only) |

**Entries.** Every `watch` entry was added on 2026-12-12 by the Basalt plan thread at the owner's request (keep
checking upstream for new improvements); the reason for each is the matching row in the plan's section 4.

**Changing it.** Use `pin` to move the commit (never hand-edit `commit` without reviewing). Add or change `watch`
paths when a plan row changes, and add a `taken` entry in the same commit as any ported code, together with
`CREDITS.md`, `NOTICE` and `third_party/licenses/` updates. The project owner approves new ports.

**Risks.** A wrong `licence_files` hash would hide a licence change; a stale `commit` hides new upstream work; a `taken`
entry missing for ported code breaks the MIT notice requirement. Watched paths that upstream renames stop reporting:
`status` then shows no commits for that item, so re-check paths when a release note mentions a refactor.
