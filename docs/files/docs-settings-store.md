# Documenter settings store (`develop/docs.json`)

**Added:** 2026-12-07 for the [documenter](../features/documenter.md) (plan `DOC-9`). Requested by the project owner
in the thread "Build native documenter and project summaries".

## What it is

A small JSON file next to the Develop board in the NEXUS Desktop data folder
(`<data>/develop/docs.json`), holding the documenter settings of each Develop project. Read and written by
`claude-rust/core/src/docs_kit.rs` (`DocsStore`); written only through `nexus-develop docs settings set` (the person).
The MCP model actor has no way to change it.

## Format

```json
{
  "version": 1,
  "projects": {
    "pj_0123456789abcdef": {
      "enabled": false,
      "docsDir": "docs",
      "historyDir": "HistoryTest",
      "privacy": "public",
      "autoDraft": false,
      "summaryDays": 7
    }
  }
}
```

| Key | Type | Default | Allowed | Required | Description | Security impact |
|---|---|---|---|---|---|---|
| `version` | number | 1 | 1 | yes | File format. | Unknown versions are refused (fail closed). |
| `projects` | object | `{}` | at most 1,000 entries, keys are Develop project ids | yes | Settings per project. | Ids checked (`develop::is_id`). |
| `enabled` | bool | false | – | no | Turns the documenter on for the project (off by default). | Opt-in (CISA Secure by Design: secure defaults). |
| `docsDir` | string | `docs` | 1..4 parts of `[A-Za-z0-9._-]`, no `.`/`..` | no | Docs folder inside the project. | Cannot point outside the project (CWE-22). |
| `historyDir` | string | `HistoryTest` | as above | no | Test history folder. | As above. |
| `privacy` | string | `public` | `public`, `private` | no | How a project-memory export of this project is redacted. | `public` is the safer default (CWE-200, CWE-359). |
| `autoDraft` | bool | false | – | no | Draft (show, never write) a changelog section when a board item finishes. Planned with `DOC-10`. | No writes without the person. |
| `summaryDays` | number | 7 | 1..3650 | no | Window of the project summary. | – |

The portable form used in nexus-settings/1 bundles has the same keys plus `"schema": "nexus-docs-settings/1"` and no
paths outside the project. No key holds a secret.

## Changing it

`nexus-develop docs settings set --project=pj_... '{"schema":"nexus-docs-settings/1","enabled":true}'`. Unknown keys
are ignored; every value is validated before saving; the file is written atomically (mode 0600) under an exclusive
lock (`docs.lock`). A damaged file is refused rather than repaired.

## Risks of misconfiguring it

Turning `privacy` to `private` on a project whose memory is copied into a public repository would publish
unredacted notes; keep `public` for public repositories.
