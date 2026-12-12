# Skill import: Agent Skills collections as searchable reference text (`NTI-26`)

Status: **Built** (2026-12-12). Plan row: [`NTI-26`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Import gate met:
213 of 213 `SKILL.md` files in four real collections.

## 1. Overview

Skill collections (anthropics/skills, vercel-labs/agent-skills, obsidian-skills, scientific skills, a project's own
`.claude/skills/`) use one shape: a folder per skill with a `SKILL.md` (front matter `name` and `description`, optional
`license` and `allowed-tools`, then Markdown instructions) and other files the skill uses (scripts, templates,
reference text). `nexus-catdb skills import` reads such a collection into a category database under
`skills/<collection>/<name>` and a skill set JSON (`nexus-skills-v1`); `skills pick "task"` suggests the skills that fit.

Where it sits next to EMB-5: the `nexus-embodb` skill library (`.nxskill`) holds **motor** skills, proven screen
routes an agent replays. Instruction skills are text a model reads; they live in catdb next to the agent roster
(`roles/`, NTI-12) and are found by the same search.

## 2. How it works

```mermaid
flowchart LR
  C[collection folder] -->|walk: SKILL.md, depth 6, no links| P[parse front matter + body]
  P --> S[SkillProfile: name, description, licence, tools asked, instructions, resources + SHA-256, flags]
  S -->|teach skills/collection/name| DB[(category database)]
  S -->|--out| J[skills.json nexus-skills-v1]
  T[task text] -->|skills pick| DB
```

Key parts (`crates/nexus-catdb/src/skills.rs`): `import_dir`, `parse_skill` (the roster's line-based front matter
parser, no YAML library), `list_resources`, `teach_set`, `pick`, `wrap_skill` (the only way instructions are shown to a
model). A folder that has a `SKILL.md` is not searched for more skills; its contents are that skill's resources.

## 3. How it is secure

Threat model: a collection is third-party text and files. It can carry prompt injection in instructions, ask for
tools, ship scripts, contain links pointing elsewhere, or be huge.

| Threat | Control | Standard |
|---|---|---|
| Instructions tell a model to widen its tools or skip approvals | `allowed-tools` kept as `tools_requested` (display only); `wrap_skill` labels the text as reference that cannot grant tools, change approvals or the sandbox; `scan_flags` marks override / tool-grant / pipe-to-shell phrases | OWASP LLM01, LLM06; NIST AC-6 |
| A skill's scripts run on import | Resource files are never executed, read into a prompt or copied: only path, size, SHA-256 and a `script` mark (extension or executable bit) are kept | CWE-94, NIST CM-7 |
| Links to files outside the collection | Links are skipped, never followed (`file_type` does not follow links) | CWE-22, CWE-59 |
| Resource exhaustion | 50,000 entries, 2,000 skills, 256 KiB per `SKILL.md`, 500 resources per skill, 16 MiB hashed per resource, 512 MiB total | CWE-400 |
| Bad names reaching the database | Names `[a-z0-9-]` 1..64 (Agent Skills rule), collection slug `[a-z0-9-]` 1..48 | CWE-20 |
| Tampering after import | SHA-256 per `SKILL.md` and per resource in the skill set | NIST SI-7 |

## 4. How to use it

```bash
git clone https://github.com/anthropics/skills /tmp/anthropics-skills
nexus-catdb --db skills.catdb skills import --from /tmp/anthropics-skills --collection anthropics \
  --upstream anthropics/skills@c82f95b --out skills.json
nexus-catdb --db skills.catdb skills pick "turn this spreadsheet into a slide deck"
```

All flags: [`commands/nexus-catdb.md`](../commands/nexus-catdb.md).

## 5. Dependencies

No new crates (serde, sha2, hex, rusqlite FTS5 already used by `nexus-catdb`). Collections are not vendored; their
licences stay with them (each `SKILL.md` may name its own `license`).

## 6. Limitations & known risks

- Suggestions are BM25 over name, description and instructions; no routing accuracy gate was set for skills.
- `scan_flags` is a phrase list, not a classifier; the real control is that text never changes tools or approvals.
- A collection that nests skills inside another skill's folder imports only the outer one.

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| per-file `bad_name` | `name` has capitals, spaces or is over 64 characters | fix upstream (the Agent Skills format requires lower-case names) |
| per-file `duplicate_name` | two skills share a name | import them as two collections |
| `bad_collection` | `--collection` is not `[a-z0-9-]` | choose a slug such as `team-skills` |

## 8. Test evidence

- `HistoryTest/runs/2026-12-12_215730Z_skills-import_1dd1e7a` (pass): `scripts/research/nti26_skill_import_gate.sh`;
  anthropics 20/20, vercel 9/9, obsidian 7/7, scientific 177/177; 0 errors; 0 flagged; 134 skills ship scripts.
- `HistoryTest/runs/2026-12-12_215757Z_roster-followups_1dd1e7a` (pass): `skills` unit tests (nested skills,
  resources, flags, links, duplicate and bad names, teach and pick).
