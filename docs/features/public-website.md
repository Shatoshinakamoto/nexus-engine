# Public website (`site/`)

*Added 2026-12-01. Code: `site/` (content in `site/content/`, tools in `site/tools/`, example apps in
`site/examples/`). Commands: [`commands/site-tools.md`](../commands/site-tools.md). Publication rules:
[`files/site-publication-rules.md`](../files/site-publication-rules.md).*

## 1. Overview

The public NEXUS website is a static site, built from this repository and served by Vercel without a build step. It
is written for two readers at once: people who want to use NEXUS (plain-English explanations, tutorials, copyable
example pages) and engineers who build on it (route tables, request fields and limits read from the Rust source,
the math, and the security controls).

| Section | What it holds |
|---|---|
| Learn | Full-stack guides (`full-stack-architecture`, `mathematical-foundations`, `native-backends-and-backports`, `sandbox-and-mcp-security`, `configuration-master-guide`, and feature deep-dives), each pairing plain-English explanations with full technical and mathematical rigor. Since 2026-12-22 also 13 guides to newer features, in the groups "Agents and tools" (tool calls, terminal agent, browser agent, Develop tab, documents and notebook, memory, quality hub) and "Scores, sharing and licences" (benchmark scores, community hub, settings codes, licences and routing), plus distillation and low-bit and expert models. Each of these says what is off by default, what is not tested on Windows, and links the archived run behind every number |
| Tutorials | Interactive follow-along tutorials with persisted progress checkboxes, real code tabs, "Run against my engine" panels, and real recorded responses |
| Examples | Working zero-build web pages (`site/examples/apps/*` including `fullstack-console` and `runtime-inspector`) and scripts (`site/examples/scripts/*`), shown with their full source |
| Visual Lab | Interactive labs, each with a Claude view (the steps) and a Gemini view (the numbers). A lab in the format of 2026-12-22 takes every number from a model that follows named functions and constants in this repository, and a checker enforces it ([page](site-visual-lab.md)). Labs without that format are being moved to it |
| HTTP API | Every runtime and proxy route, generated from the Rust routers |
| Benchmarks | Measured `RCR-14` Rubik's Cube concurrent/MoE serving charts, size-ladder dynamic slicing tables, W4 native/HTTP runs, harness inventory, and N9/N10 hardware roofline bounds |
| TestHistory | Interactive searchable archive over all `HistoryTest/runs/` records (`assets/history-runs.json`, scrubbed via `scrub.mjs`) plus area, recent, and W1–W8 real-run wave views |
| Reference | Allow-listed repository documents |
| Roadmap | Status counts across all 10 feature plans (including `MPX`), `M1`–`M10` milestones, `UIP-01`–`UIP-13` desktop parity, `F-01`–`F-NN` capabilities, and the 191-task Universal `.nxm` backlog |

"Real, not mock" is the rule for every example: the example apps and scripts call a running NEXUS runtime, and every
response shown as "recorded from a real run" was written by `site/tools/capture.mjs` from a real runtime.

### Links to the other NEXUS sites (2026-12-22)

Four NEXUS projects publish a site (Engine, Database, P2P Network, P2P IDE). Every page carries a project bar under
the header and a "NEXUS projects" row in the footer; the home page has a card and a table row per project; the
credits page lists the repositories; the Visual Lab index links the labs of the other sites. All of it is written
from one list, `site/tools/ecosystem.json`, that is identical in the four repositories
([`files/site-ecosystem.md`](../files/site-ecosystem.md)). `check.mjs` fails when a link goes to a page a sister
site does not promise ([`commands/site-check-ecosystem.md`](../commands/site-check-ecosystem.md)). It also fails
on a guide, tutorial or example that names a command, option, route or variable the code does not have
([`commands/site-check-pages.md`](../commands/site-check-pages.md)).

### Deployment

Vercel deploys `site/` from the branch `site-live`. A workflow moves that branch to `main` when a push to `main`
changed something under `site/`. Work branches and other pushes make no deployment ([`configuration/site-vercel.md`](../configuration/site-vercel.md)).

## 2. How it works

```mermaid
flowchart LR
    C[site/content/*.page] --> B[build.mjs]
    D[docs/** allow-listed] --> B
    R[Rust routers and constants] --> B
    T[content/transcripts/*.json] --> B
    X[site/examples/** source] --> B
    B --> H[site/**.html + diagrams + search index]
    H --> K[check.mjs: links, CSP policy, privacy, structure, headers]
    K --> V[Vercel serves site/ as static files]
    RT[(nexus-runtime on 127.0.0.1:11436)] --> CAP[capture.mjs] --> T
    H -.served from localhost.-> P[Live panels and example apps] -.fetch.-> RT
```

- **Generators** (`gen` blocks in pages) read facts from the source at build time: constants, request structs, enums,
  route lists, real files (`gen source`) and recorded transcripts (`gen transcript`). A generator that cannot find
  its input fails the build.
- **Live panels** (` ```live ` blocks, `assets/live.js`) send the shown request to the reader's own engine when the
  page is served from localhost, next to the recorded response.
- **Example apps** are plain `index.html` + `app.js` + `style.css` folders with no dependencies.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Script injection through page content or model output | No inline script or style anywhere (checked); CSP `script-src 'self'; style-src 'self'`; example apps render model output with `textContent` only | CWE-79, OWASP A03, ASVS V14.4 |
| A public page using a visitor's local engine | The runtime's CORS allow-list answers only `localhost` / `127.0.0.1` origins; the site's CSP `connect-src` allows only `'self'` and loopback | NIST SC-7 |
| An example sending prompts to another host | Every example validates the engine address against loopback http before any request | CWE-918 |
| Private material published | Allow-list publishing with a deny-list and redactions (`lib/docs.mjs`); `check.mjs` privacy scan of every output file | CWE-200, CWE-532 |
| Secrets in recorded transcripts | The capture plan has no management route and sends no `Authorization` header; local paths are redacted | CWE-200, CWE-798 |
| Third-party code at run time | No CDN; three.js is vendored at a pinned version with SHA-256 sums; no analytics | SLSA, NIST SP 800-161 |
| A public page linking to a private or renamed repository, or to a stranger's host | Cross-site links come only from the validated list (`ecosystem.json`: https, host allow-list, public-repository allow-list); `check.mjs` refuses any other link into the project account | CWE-200, CWE-601, CWE-183 |
| Clickjacking | `X-Frame-Options: DENY` (example apps: `SAMEORIGIN`), `frame-ancestors` | CWE-1021 |
| Resource exhaustion in examples | Timeouts on every request, Stop buttons, length caps | CWE-400 |

## 4. How to use it

```sh
cd site/tools && npm ci                       # once: pinned build dependencies
node site/tools/build.mjs                     # build
node site/tools/check.mjs                     # must print 0 problems
node site/tools/serve.mjs --port 8080         # preview with production headers
```

To refresh the recordings, start a runtime and run `node site/tools/capture.mjs --model <name>`, then rebuild. To add
a tutorial, write `site/content/tutorials/<name>.page` with front matter `title`, `description`, `group`, `order`.

## 5. Dependencies

| Package | Version | Purpose | CVE check |
|---|---|---|---|
| markdown-it | 15.0.3 | Markdown rendering (build time) | `npm audit` 2026-12-01: 0 vulnerabilities |
| markdown-it-container | 4.0.0 | `:::` blocks (build time) | same |
| highlight.js | 11.12.0 | Code highlighting at build time | same |
| katex | 0.19.1 | Math rendered to HTML at build time | same |
| mermaid | 12.4.0 | Diagrams rendered to SVG at build time | same |
| three | 0.187.0 | Visual Lab (the only code shipped to browsers; vendored) | same |

The example apps and scripts have no dependencies (browser `fetch`, Python standard library, bash + curl).

## 6. Limitations and known risks

- Live panels and example apps cannot reach an engine from the public site (by design); readers must serve the site
  or the example folder from localhost.
- Recorded transcripts are from a 0.5B model on a 4-core cloud CPU: answers are sometimes wrong and timings are slow.
  They are kept as recorded; re-run `capture.mjs` with a larger model to refresh them.
- Source line ranges in `gen source` blocks are fixed numbers; a change to a shown file can shift them (the build
  still succeeds). Review the tutorial pages after editing an example file.
- Visual Lab numbers are worked out in the browser from a formula; they are not the engine running and not measurements.
  A lab that has no spec yet has not been compared with the code (`node site/tools/check-labs.mjs` counts them).
- Visual Lab labels are laid out each frame so they do not cover each other. On a small stage a label can lose its
  second line or be hidden while another label needs its place; the side panel always shows the full text.
- The list of sister sites is a copy in four repositories. A change must be copied to all four (the command page
  shows the checksum comparison).

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `transcript <id> not recorded` warning | Run `capture.mjs` against a runtime, or remove the block |
| A live panel says "public copy of this site" | Serve the site locally with `serve.mjs` |
| An example says "Could not reach the runtime" | Start the runtime, and open the example from `http://127.0.0.1:<port>/` |
| `check.mjs` reports a `javascript` URL | Visible page text has the word javascript directly followed by a colon; reword it |

## 8. Test evidence

- 13 new Learn guides: build, links, and a browser sweep of all Learn pages at desktop and phone size, 74 views without a finding: [`2026-12-22_143159Z_site_16f2ba6`](../../HistoryTest/runs/2026-12-22_143159Z_site_16f2ba6/RUN.md)
- Example apps and a live API panel against a real runtime, 7 of 7 checks: [`2026-12-01_154742Z_site_4dd58e5`](../../HistoryTest/runs/2026-12-01_154742Z_site_4dd58e5/RUN.md)
- Example scripts against a real runtime: [`2026-12-01_154839Z_site_4dd58e5`](../../HistoryTest/runs/2026-12-01_154839Z_site_4dd58e5/RUN.md)
- Build and pre-publication check, 0 problems: [`2026-12-01_154851Z_site_4dd58e5`](../../HistoryTest/runs/2026-12-01_154851Z_site_4dd58e5/RUN.md)
- Dependency scan (osv-scanner, npm audit), 0 vulnerabilities: [`2026-12-01_155144Z_security-scan_4dd58e5`](../../HistoryTest/runs/2026-12-01_155144Z_security-scan_4dd58e5/RUN.md)
- Secret scan (gitleaks), one reviewed false positive: [`2026-12-01_155249Z_security-scan_4dd58e5`](../../HistoryTest/runs/2026-12-01_155249Z_security-scan_4dd58e5/RUN.md)
