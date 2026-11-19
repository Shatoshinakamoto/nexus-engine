# NEXUS Engine — landing site

A dependency-free static site (one HTML file, one stylesheet, one script) that
summarises the project and links into the repository docs.

## Local preview

```bash
python3 -m http.server 8080 --directory site
# open http://127.0.0.1:8080
```

This is the authoritative way to preview the site: there is no build step, no
bundler and no framework.

## Deployment

| Item | Value |
| --- | --- |
| Vercel project | `nexus-engine-docs` (`prj_fuJi1EdWcsxLApqKDO8DJn7CTUp2`) |
| Team | `DBlockbuster` (`team_Wc7ZbPCm7zzqTDqOmv4JiICR`) |
| Production alias | https://nexus-engine-docs-db-lockbuster.vercel.app |
| Stable alias | https://nexus-engine-docs-sigma.vercel.app |
| Latest deployment | `dpl_aY5FwqRw2NnipT1Yxf9g9uhL7F4y` (READY, promoted to production) |

### Two project settings still need a click in the dashboard

The deployment itself succeeds, but `nexus-engine-docs` was created through the
Vercel API without dashboard defaults, so two settings block a public site.
Neither can be changed with the API surface available here.

1. **Deployment protection.** The project has
   `ssoProtection.deploymentType = "all_except_custom_domains"`, so every
   `*.vercel.app` URL redirects to a Vercel login page.
   *Fix:* Project → Settings → Deployment Protection → Vercel Authentication →
   **Disabled** → Save.
2. **Framework preset.** The deployment API rejects `framework: null` and does
   not accept `other`/`static`, so the project is pinned to a preset with
   `buildCommand = "true"` and `outputDirectory = "."`. That combination makes
   Vercel publish the uploaded tree as a serverless deployment, so the assets end
   up under `/src/` instead of at the root.
   *Fix:* Project → Settings → Build and Deployment → **Framework Preset: Other**,
   Build Command empty, Output Directory empty, Install Command empty → Save.

After those two changes, redeploy (dashboard "Redeploy" on the latest deployment,
or `vercel deploy site --prod`). The site should then serve from `/` with
`styles.css`, `main.js` and `favicon.svg` next to it.

### Deploying again with the CLI

```bash
npm i -g vercel
vercel login
vercel link --project nexus-engine-docs --scope db-lockbuster
vercel deploy site --prod
```

`site/vercel.json` sets `cleanUrls`, `trailingSlash: false`, security headers
(`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
`Permissions-Policy`) and a strict same-origin CSP, plus short-lived caching for
the static assets. The CLI honours it; deployments made purely from the API
surface used earlier cannot send this file, which is why the headers are not yet
applied in production.

## Editing

- Content: `index.html`
- Styling: `styles.css` (tokens at the top, responsive rules at the bottom)
- Behaviour: `main.js` (sticky nav, mobile menu, tabs, copy buttons)

Keep the copy factual: measured numbers must be reproducible with
`nexus-benchmark`, and the status section must match `PROJECT.md`.

## Content invariants

- No inline `<style>` blocks, inline `style=` attributes or inline event
  handlers, so the strict CSP in `vercel.json` never needs `unsafe-inline`.
- No third-party fonts, scripts or analytics: the page loads three local
  assets and nothing else.
- All outbound links point at `github.com` paths that exist in `main`.
