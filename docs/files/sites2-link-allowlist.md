# sites2 link allow-list and upload exclusions (`sites2/tools/check.mjs`, `sites2/.vercelignore`)

*Added 2026-12-22. Feature: [`features/sites2-prototype.md`](../features/sites2-prototype.md). Host headers:
[`configuration/sites2-vercel-json.md`](../configuration/sites2-vercel-json.md). Media list:
[`files/sites2-media-provenance.md`](sites2-media-provenance.md).*

Two short lists decide where the prototype may send a visitor and which files reach the host. A change to either
needs a review by the repository owner.

## 1. Outbound link allow-list (`ALLOWED_PREFIXES` in `sites2/tools/check.mjs`)

**Format:** a JavaScript array of URL prefixes. **Read by:** `check.mjs`, which fails on any `href` or `src` that
leaves the site and does not start with one of them. **Syntax:** a full `https://` prefix; matching is a plain
"starts with", so each entry ends with `/` or is a repository path that cannot be extended into another owner's.

```js
const ALLOWED_PREFIXES = [
  'https://nexus-engine-docs-sigma.vercel.app/',
  'https://github.com/Shatoshinakamoto/nexus-engine',
  'https://nexus-database-docs.vercel.app/',
  'https://p2p-ai-docs.vercel.app/',
  'https://nexus-p2p-ide-docs.vercel.app/',
];
```

| Entry | Why it is there | Extra check | Requested by | Added |
|---|---|---|---|---|
| `https://nexus-engine-docs-sigma.vercel.app/` | The current public NEXUS site. The prototype does not copy the documentation; "Docs" and "Read more" links go there | The path must be a page that exists in `site/` in this repository | the owner's sites2 prototype task | 2026-12-22 |
| `https://github.com/Shatoshinakamoto/nexus-engine` | Source, releases, and the archived test run each evidence chip points at | A `blob/main/` or `tree/main/` path must exist in this repository (no `..`, no absolute path) | the owner's sites2 prototype task | 2026-12-22 |
| `https://nexus-database-docs.vercel.app/` | The sister project's site (NEXUS Database), linked once in the footer. The engine is built with that project's source, and the live site links it too | Every page must link it with the name and address in `site/tools/ecosystem.json` | the owner's sites2 prototype task (found missing when the pages were compared with `main`) | 2026-12-22 |
| `https://p2p-ai-docs.vercel.app/` | The sister project's site (peer network), linked once in the footer | Every page must link it with the name and address in `site/tools/ecosystem.json` | the owner's sites2 prototype task | 2026-12-22 |
| `https://nexus-p2p-ide-docs.vercel.app/` | The sister project's site (IDE), linked once in the footer | Every page must link it with the name and address in `site/tools/ecosystem.json` | the owner's sites2 prototype task | 2026-12-22 |

Every outbound `<a>` must also carry `rel="noopener noreferrer"`, and no link may use `http:` or a script scheme.

**Two lists, two jobs.** The three sister sites are written into the footer from `site/tools/ecosystem.json`, the list
that all four NEXUS sites share ([`site-ecosystem.md`](site-ecosystem.md)). That list says which links a page must
have. This one says where a page may lead, and it is never read from data: when the shared list gets a new address,
`check.mjs` fails until a person has added the prefix here (CWE-601, NIST CM-3).

Not on the list, on purpose: any site the design took layout ideas from, any font or script host, any analytics
or embed host, any social network. The prototype loads nothing from another origin and links only to NEXUS's own
places.

**Safe change:** add a prefix only for a place the project controls or a stable public reference; write the row
above (why, who asked, date) in the same change; end the prefix with `/` unless it is a repository path; run
`node sites2/tools/check.mjs` and `node sites2/tools/test-check.mjs` (which proves an off-list link, a look-alike
host, a missing `rel`, a made-up repository path, a missing sister site and a misnamed one are each refused).

**Risks:** a broad prefix (a whole host such as `https://github.com/`, or a prefix without the trailing slash such
as `https://example.org` that also matches `https://example.org.attacker.test/`) lets a later edit send visitors
anywhere under it (CWE-601). A link to a repository path that does not exist tells visitors there is evidence
where there is none (CWE-345); the path check exists for that reason. The repository is public, so these links open
without signing in (checked on 2026-12-22: the repository, the release page and a page under `docs/` each answer 200
to a request without an account). A run or page that exists only on this branch gives a not-found page until the
branch is merged.

## 2. Upload exclusions (`sites2/.vercelignore`)

**Format:** one path pattern per line, `#` comments, same syntax as `.gitignore`. **Read by:** Vercel when a
deployment is created, by `serve.mjs` in spirit (it hides the same paths locally), and by `check.mjs`, which fails
if an entry is missing or if a page links to an excluded file.

| Entry | Why it is there | Requested by | Added |
|---|---|---|---|
| `tools` | Build and test scripts, the lockfile and (when installed) `node_modules`. Nothing a browser needs; keeping them off the host removes attack surface (NIST CM-7, CWE-538) | the owner's sites2 prototype task | 2026-12-22 |
| `src` | Page templates and the media list. They are already rendered into the HTML | the owner's sites2 prototype task | 2026-12-22 |
| `.generated.json` | The list of page digests; a build aid | the owner's sites2 prototype task | 2026-12-22 |
| `README.md` | Notes for people working on the folder, not a page | the owner's sites2 prototype task | 2026-12-22 |

**Safe change:** add an entry for any new file that is not a page or an asset; never remove one of the four
above (`check.mjs` requires them). After a change run `node sites2/tools/check.mjs` and
`node sites2/tools/test-browser.cjs` (which asks the local server for `/tools/build.mjs`, `/src/layout.mjs`,
`/README.md`, `/.generated.json`, `/.vercelignore` and a path outside the folder, and expects 404 for each).

**Risks:** removing `tools` would publish the scripts and, if someone ran `npm ci` before deploying, a
`node_modules` folder. Nothing in them is secret, but they are code the site does not need (CWE-538). An entry that
is too broad (for example `assets`) would break the site, which the browser tests catch.

## 3. What is allowed at the top of `sites2/`

`check.mjs` also keeps a list of the names that may exist at the top level of `sites2/`, so that a stray file
(an export, a backup, a note) cannot be published by accident:

`index.html`, `404.html`, `models`, `desktop`, `assets`, `src`, `tools`, `vercel.json`, `.vercelignore`,
`.generated.json`, `README.md`, `.gitignore`.

All were added 2026-12-22 with the prototype. Adding a page means adding its folder name here and to the page list
in `sites2/tools/build.mjs`, in the same change.
