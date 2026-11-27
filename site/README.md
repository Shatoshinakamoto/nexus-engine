# NEXUS Engine — documentation site

A dependency-free static site summarizing the project and linking to repository
documentation. The screenshot gallery contains copies of the repository-tracked
`docs/screenshots/` captures. Those captures include demo/mock environments and
experimental planning views, not independently verified inference results.

The `#unx` section carries the Universal NXM plan's roadmap-correlation flow (how
side roadmaps land on the page-09 register through the master index), the phase
flow, the shipped inspect-and-tag pipeline, the local discovery surface (store
readers and job records) and the native inference line (N3) as CSS diagrams, plus
the page-09 register's just-shipped and up-next lists. Content is reviewed against
a named repository snapshot (`cda3d4b`, 2026-11-26: fuzz program, declared
metadata, template sandbox and probe-ledger rounds) in the status section.

## Local preview

```bash
python3 -m http.server 8080 --directory site
# open http://127.0.0.1:8080
```

There is no build step or framework. Edit `index.html`, `styles.css` and
`main.js`. When changing screenshots, keep the site copies synchronized with the
originals and retain the context in `docs/features/desktop-app.md`.

## Deployment

The existing public site is https://nexus-engine-docs-sigma.vercel.app,
project `nexus-engine-docs` in team `DBlockbuster`. Deploy the `site/` directory,
including its images and `vercel.json`, to that project. A CLI deployment applies
the security headers and CSP:

```bash
vercel link --project nexus-engine-docs --scope db-lockbuster
vercel deploy site --prod
```

The GitHub repository is private; repository links require authorized access.
Vercel Git automatic deployments were disabled when this site was reviewed. Do
not assume a branch push updates production. An earlier connector deployment
uploaded only five text files and did not apply `vercel.json`: the connector's
file upload path cannot independently upload binary assets, and its JSON data
coercion prevented uploading the config as a text file. Redeploying that old
artifact will not publish new edits. After deployment, verify the public alias,
headers, image responses, links and mobile layout. Edge caching may briefly
serve a previous document; use a cache-busting query when checking.

## Content principles

- Distinguish implemented paths, experiments, planning and measured outcomes.
- Link to the evidence and record the revision or scope of reported results.
- Do not imply demo screenshots establish model size, speed, or GPU execution.
- Keep local assets same-origin to comply with the declared CSP; do not include
  private validation bundles, credentials, analytics or third-party scripts.
