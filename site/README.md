# NEXUS Engine documentation site (`site/`)

The public website of NEXUS Engine: <https://nexus-engine-docs-sigma.vercel.app/>. It is a static site. A Node
builder writes every page from sources in this repository, the pages are committed, and Vercel serves the folder as
plain files. There is no build step on Vercel and no third-party script, font or analytics on any page.

This file is a short map. The full pages are in `docs/`:

| Topic | Page |
|---|---|
| What the site holds, how it works, how it is secured | [`docs/features/public-website.md`](../docs/features/public-website.md) |
| The tools (`build.mjs`, `check.mjs`, `serve.mjs`, `vendor.mjs`, `capture.mjs`) and their flags | [`docs/commands/site-tools.md`](../docs/commands/site-tools.md) |
| The check of links between the NEXUS sites | [`docs/commands/site-check-ecosystem.md`](../docs/commands/site-check-ecosystem.md) |
| What may be published (allow-list, deny-list, redactions) | [`docs/files/site-publication-rules.md`](../docs/files/site-publication-rules.md) |
| The list of NEXUS sites every page links to | [`docs/files/site-ecosystem.md`](../docs/files/site-ecosystem.md) |
| `vercel.json`: deployment rules, redirects, security headers | [`docs/configuration/site-vercel.md`](../docs/configuration/site-vercel.md) |

## Layout

| Path | What it is | Published |
|---|---|---|
| `content/` | Page sources (`.page` files, section lists, recorded transcripts) | no (source only) |
| `tools/` | The builder, the checks, the local server and their pinned dependencies | no |
| `assets/` | Style sheet, page scripts, the Visual Lab engine and scenes, search index | yes |
| `vendor/` | The pinned three.js copy the Visual Lab uses, with SHA-256 sums | yes |
| `lab/`, `learn/`, `tutorials/`, `examples/`, `api/`, `reference/`, `benchmarks/`, `test-history/`, `roadmap/`, `gallery/` | Generated pages, one folder per section | yes |
| `diagrams/` | Diagrams rendered to SVG at build time | yes |
| `vercel.json` | Deployment rules and response headers | read by Vercel |

Do not edit a generated `.html` file by hand: the next build overwrites it. Change the `.page` source, the document
under `docs/` or the builder instead.

## Build, check, preview

```sh
cd site/tools && npm ci --ignore-scripts      # once: pinned build dependencies, lockfile hashes verified
node site/tools/build.mjs                     # write every page
node site/tools/check.mjs                     # links, script and style policy, privacy scan, headers, sister-site links
node site/tools/serve.mjs --port 8080         # preview on 127.0.0.1 with the production headers
```

`check.mjs` must print "no problems" before a change is merged.

## Deployment

The Vercel project `nexus-engine-docs` is connected to this repository with the root folder `site`. A merge to `main`
that changes something under `site/` is deployed to production. Other branches are not deployed, except branches
named `site-preview/<topic>`, which get a preview address. A push that changes nothing under `site/` makes no
deployment. The rules are in `vercel.json` and explained in
[`docs/configuration/site-vercel.md`](../docs/configuration/site-vercel.md).

After a deployment, check the other sites still fit:

```sh
node site/tools/check-ecosystem.mjs --site engine --live
```

## Rules for content

- Describe what is in the code on `main`. Say plainly when something is off by default, experimental, planned, or
  not yet tested on Windows.
- A number needs a recorded run behind it. Link the run in `HistoryTest/`.
- Examples call a real running engine. No mock responses.
- Everything loads from this site's own address. No script or style inside a page (the Content-Security-Policy
  refuses it, and `check.mjs` fails the build).
- Link to another NEXUS site only through a page that site promises in `tools/ecosystem.json`.
- No credentials, private host names or personal details, in pages or in comments.
