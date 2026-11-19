# NEXUS Engine — landing site

A dependency-free static site (one HTML file, one stylesheet, one script) that
summarises the project and links into the repository docs.

## Local preview

```bash
python3 -m http.server 8080 --directory site
# open http://127.0.0.1:8080
```

This is the authoritative way to iterate: there is no build step, no bundler and
no framework.

## Live deployment

| Item | Value |
| --- | --- |
| **Public URL** | https://nexus-engine-docs-sigma.vercel.app |
| Vercel project | `nexus-engine-docs` (`prj_fuJi1EdWcsxLApqKDO8DJn7CTUp2`) |
| Team | `DBlockbuster` (`team_Wc7ZbPCm7zzqTDqOmv4JiICR`) |
| Current deployment | `dpl_3rWBRz2ake76GUoBqKxSxbwW2CdB` (READY, promoted to production) |
| Deployment URL | https://nexus-engine-docs-ll1ehwyyf-db-lockbuster.vercel.app |
| Settings | framework `null`, build/install/output commands empty, deployment protection off |

Verified end to end on the current deployment:

- `list_deployment_files` reports the uploaded sha1 per file, and all five match
  the working tree byte for byte
  (`index.html 2dd47073…`, `styles.css bde0bb4e…`, `main.js 34b9532e…`,
  `favicon.svg 29a799e6…`, `robots.txt 65990256…`).
- `https://nexus-engine-docs-sigma.vercel.app/?cb=<n>` renders the current page:
  twenty-one features, the **Desktop** section (`#desktop`), and the `M6` row in
  the milestone table.

Note: the production edge caches the document. A plain fetch of `/` right after a
deploy can still return the previous page for a short while — append a query
string to bypass it, and rely on the file hashes above rather than a single
cached read when verifying a deploy.

The second, automatically generated alias
(`nexus-engine-docs-db-lockbuster.vercel.app`) still responds with the Vercel
login gate, even though it is assigned to the same deployment and the project
has no SSO protection configured. Use the `sigma` hostname until that clears.

## Deploying again

Two options:

```bash
# 1. CLI (recommended: it also applies site/vercel.json)
npm i -g vercel
vercel login
vercel link --project nexus-engine-docs --scope db-lockbuster
vercel deploy site --prod
```

2. Redeploy the latest deployment from the Vercel dashboard.

Either way the uploaded tree is published as-is: the project has no framework
preset and no build command, so Vercel serves the files straight from the
upload root.

### Security headers

`site/vercel.json` declares `cleanUrls`, `trailingSlash: false`, security headers
(`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
`Permissions-Policy`) and a strict same-origin CSP, plus short-lived caching for
the static assets.

It is **not** applied to the current deployment: the API-only deploy path used
so far cannot send a file that is itself JSON (the payload layer coerces it into
an object, and the API rejects non-string file data). A CLI deploy from this
directory applies it automatically.

The page is written so that the CSP is satisfied without `unsafe-inline` — no
inline `<style>`, no `style=` attributes, no inline event handlers — so turning
the headers on is a pure win with no markup changes.

## Editing

- Content: `index.html`
- Styling: `styles.css` (tokens at the top, responsive rules at the bottom)
- Behaviour: `main.js` (sticky nav, mobile menu, tabs, copy buttons)

Keep the copy factual: measured numbers must be reproducible with
`nexus-benchmark`, and the status section must match `PROJECT.md`.

## Content invariants

- No third-party fonts, scripts or analytics: the page loads three local assets
  and nothing else.
- All outbound links point at `github.com` paths that exist in `main`.
