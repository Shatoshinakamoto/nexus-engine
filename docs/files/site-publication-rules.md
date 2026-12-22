# Site publication rules (`site/tools/lib/docs.mjs`, `site/.vercelignore`, `site/vercel.json`)

*Added 2026-12-01. Feature: [`features/public-website.md`](../features/public-website.md).*

The repository is public (it was private when this page was written), but not every working file in it is written
for readers, and the website shows only what was chosen for it. Three files decide what is shown. Changes to any of them
need a review by the repository owner.

## 1. Document allow-list (`site/tools/lib/docs.mjs`)

**Format:** JavaScript constants. **Read by:** `build.mjs` (what to publish) and indirectly `check.mjs`.

| Constant | Entries | Why | Added |
|---|---|---|---|
| `PUBLISHED_DOC_DIRS` | `features`, `configuration`, `commands`, `files`, `architecture`, `specs`, `roadmap`, `research`, `track2`, `qa`, `security`, `user-guide`, `release` under `docs/` | documentation written for users and reviewers | carried over from the earlier site branch; documented 2026-12-01 |
| `DENY` | `docs/roadmap/universal-nxm/review/` | internal review working papers with unresolved findings | carried over; documented 2026-12-01 |
| | `docs/qa/real-run-test-plan.md` | names the owner's test machine | carried over; documented 2026-12-01 |
| | `docs/qa/real-run/bug-ledger.md` | open defect ledger | carried over; documented 2026-12-01 |
| | `docs/qa/mock-audit-2026-11-29.md` | internal audit working paper | carried over; documented 2026-12-01 |
| | `docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md` | 9.5 MB generated catalogue; linked instead | carried over; documented 2026-12-01 |
| `PROJECT_DOCS` | top-level readme, project definition, changelog, credits, contributing, security policy, code of conduct, release checklist, test infrastructure, test-history rules, third-party readme | project documents a reader expects | carried over; documented 2026-12-01 |
| `REDACTIONS` | vendor support ticket ids; `file:///home/<user>/...` tool paths; one local tool's user name in example paths | identifiers useless to readers and personal to the owner | carried over; documented 2026-12-01 |

**Safe change:** add a folder or file only after reading every file it covers; add a `DENY` entry for anything that
names machines, people or open security findings. **Risk:** an over-broad entry publishes private notes (CWE-200);
`check.mjs` scans for e-mail addresses, private network addresses, user-name paths and credential shapes as a second
gate, but it cannot recognise every sensitive sentence.

## 2. Upload exclusions (`site/.vercelignore`)

| Entry | Why |
|---|---|
| `tools` | build-time code and `node_modules` |
| `content` | page sources and transcripts (already rendered into HTML) |
| `.generated.json`, `README.md`, `diagrams/*.failed`, `diagrams/.style-version` | build aids |

`site/examples/` **is** uploaded on purpose: the example apps and scripts are meant to be opened and downloaded.

## 3. Response headers (`site/vercel.json`)

| Path | Header | Value and reason |
|---|---|---|
| all | `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' http://127.0.0.1:* http://localhost:*; object-src 'none'; frame-ancestors 'none'; form-action 'none'` - no inline code, no third-party loads; live panels may call a local engine only |
| all | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cross-Origin-Opener-Policy`, `Permissions-Policy`, `Strict-Transport-Security` | standard hardening (OWASP secure headers) |
| `/examples/apps/*` | CSP with `frame-ancestors 'self'`, `X-Frame-Options: SAMEORIGIN`, `img-src` adds `blob:` | example apps may be framed by the site itself |
| `/diagrams/*` | `default-src 'none'; style-src 'unsafe-inline'` | pre-rendered Mermaid SVGs carry inline styles; no script can run in them |

**Risk:** widening `connect-src` or `script-src` would let a compromised page talk to other hosts; keep loopback
only. `check.mjs` fails if `vercel.json` stops restricting `connect-src` to loopback.

## 4. Example app trust rules (`site/examples/apps/*/app.js`)

Not a configuration file, but a rule every example follows and reviewers should check: the engine address must match
`http://127.0.0.1:<port>` or `http://localhost:<port>`; output is written with `textContent`; every request has a
timeout. A new example that breaks one of these must not be merged.
