# `scripts/gen-provider-catalog.py` — regenerate the Connections provider presets

**Purpose.** Writes `claude-ui/src/lib/providerCatalog.ts`, the presets behind Connections › **Browse providers**:
a curated list (every API-key provider 9router lists that speaks the OpenAI API, plus the big direct APIs, with
base URLs checked on each vendor's documentation on 2026-12-06) and the other OpenAI-compatible providers in the
community [models.dev](https://models.dev/) catalog. Added 2026-12-06 (Develop DEV-30, owner request).

**Synopsis.**

```bash
curl -fsSL https://models.dev/api.json -o /tmp/models-dev/api.json
python3 scripts/gen-provider-catalog.py /tmp/models-dev/api.json claude-ui/src/lib/providerCatalog.ts registry/router9-providers.json
```

**Privileges.** Ordinary non-root user; reads one file and writes one file. The script itself makes no network
requests; you download the catalog first.

## Arguments

| Position | Type | Required | Description |
|---|---|---|---|
| 1 | path | yes | The models.dev `api.json` file (read as JSON data only). |
| 2 | path | yes | The TypeScript file to write (normally `claude-ui/src/lib/providerCatalog.ts`). |
| 3 | path | no | `registry/router9-providers.json` (the 9router port's provider registry, read as data only). Its online OpenAI-format providers not listed yet join the featured list; the same allow-lists apply. Added 2026-12-06. |

There are no flags and no environment variables.

## What it keeps (security)

- Only providers whose npm package is `@ai-sdk/openai-compatible` or `@ai-sdk/openai` and whose address matches
  `https://<plain host>[/path]` (no templates like `${…}`, no credentials, query, fragment, IP or local hosts), so
  a poisoned catalog cannot point a preset at this computer (CWE-918).
- Ids, names and key names must match allow-lists; strings are written with `json.dumps`, so catalog text cannot
  inject code into the generated file (CWE-94). The file is parsed with `json.load` only (CWE-95).
- Subscription logins (Claude Code, Codex, Copilot, Cursor, Kiro, Antigravity) are not listed: they reuse another
  app's sign-in outside its terms.
- The shell checks every saved address again (`connections::check_base_url`), whatever the preset says.

## Output and exit codes

Writes the file and exits 0. A curated entry without a valid address stops the script with an `AssertionError`
(exit 1); a missing argument exits 1 with a Python `IndexError`.

## Examples

```bash
# Basic: regenerate after downloading the catalog
python3 scripts/gen-provider-catalog.py /tmp/models-dev/api.json claude-ui/src/lib/providerCatalog.ts
# Check the result
(cd claude-ui && npx tsx --test tests/provider-catalog.test.ts)
# See what changed
git diff --stat claude-ui/src/lib/providerCatalog.ts
```

Credits: models.dev (MIT, (c) 2025 models.dev / OpenCode), 9router (MIT, decolua). See `CREDITS.md`.

The generated file holds `PROVIDERS_AS_OF`, the day it was made (row OMS-E9); "Browse providers" on the Connections page
shows it. A new list comes only with a new run of this script.
