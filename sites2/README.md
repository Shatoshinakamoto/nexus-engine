# sites2: a prototype for the next NEXUS Engine website

This folder is a **prototype**. It is not the live site. The live site stays in [`site/`](../site/) and nothing here
changes it or deploys over it.

It holds three hand-designed pages (home, models, NEXUS Desktop) and a not-found page. The layout takes its cues
from product sites such as ltx.io: one big statement, the product shown at once, a gallery of what the models make,
and short proof points. The name, branding, words, pictures and code are NEXUS's own.

The rule the prototype is built around: **a page shows only what NEXUS really did.** Every picture, screenshot and
sound clip is a file from this repository with a recorded source, and every claim with a test-run chip links to that
run in `HistoryTest/` and shows the verdict the run recorded, including runs that came out partial or failed.

Full description: [`docs/features/sites2-prototype.md`](../docs/features/sites2-prototype.md).
Commands: [`docs/commands/sites2-tools.md`](../docs/commands/sites2-tools.md).

## Look at it

```bash
node sites2/tools/serve.mjs          # then open http://localhost:8090/
```

The server listens on this computer only and sends the same security headers the host would.

## Change it

| To change | Edit | Then run |
|---|---|---|
| Words, sections, layout | `src/pages/*.mjs`, `src/layout.mjs`, `src/lib.mjs` | `node sites2/tools/build.mjs` |
| Colours, type, spacing | `assets/site.css` | nothing (it is served as it is) |
| A picture, screenshot or sound clip | `src/media.json` | `python3 -I sites2/tools/media.py`, then the build |
| The two counts the pages quote (test runs, feature pages) | `src/facts.mjs` | `node sites2/tools/build.mjs` |
| The release the pages link to | see "When a new release is published" in the feature page: the link and every sentence about the old release change together | the build, then the checks |
| The names and addresses of the other NEXUS sites in the footer | `site/tools/ecosystem.json`, the list all four sites share ([how to change it](../docs/files/site-ecosystem.md)) | `node sites2/tools/build.mjs` |
| Fonts | `tools/package.json` | `cd sites2/tools && npm ci --ignore-scripts && node vendor.mjs` |

The HTML files (`index.html`, `models/index.html`, `desktop/index.html`, `404.html`) are generated and committed. Do
not edit them by hand: the check below notices.

## Check it before every commit

```bash
python3 -I sites2/tools/media.py --check   # media files match their sources and the test-run manifests
node sites2/tools/build.mjs --check        # the committed pages match the templates
node sites2/tools/check.mjs                # links, link allow-list, policy, contrast, provenance, headers
node sites2/tools/test-check.mjs           # the checker refuses 58 kinds of broken site
node sites2/tools/test-browser.cjs         # real browser: 320 to 3440 px, keyboard, no scripts, reduced motion
```

`test-browser.cjs` needs Playwright with Chromium in the test environment. Nothing else needs more than Node.js 22
and, for `media.py`, Python 3.11 with the pinned Pillow in `tools/requirements.txt`.

## What is where

```text
sites2/
  index.html, models/, desktop/, 404.html   generated pages (committed)
  assets/site.css, site.js, theme.js        the one style sheet and the two small scripts
  assets/fonts/                             Space Grotesk and Inter (OFL-1.1), with their licences
  assets/media/                             web copies of pictures, screenshots and clips + manifest.json
  src/                                      page templates, the media list and the two quoted counts (not published)
  tools/                                    build, check, serve, vendor, media, tests (not published)
  vercel.json                               response headers for the host; no build step, no automatic deployment
```

## Security in one paragraph

Static files only, no accounts, no forms, no cookies, no analytics, and no request to any other host. A strict
content security policy (`script-src 'self'; style-src 'self'; connect-src 'none'`) is set in `vercel.json` and the
pages contain no inline script or style, so the policy needs no exception. Links that leave the site come from a
short allow-list. The prototype is marked `noindex` so search engines do not take it for the public site. Details
and the standards each control maps to are in the feature page.

## Publishing

There is no automatic deployment: no Vercel project has this folder as its root, and `vercel.json` here sets
`git.deploymentEnabled` to `false`, so a project that is pointed at it later still publishes nothing on a Git push.
Do not deploy this to production without the owner's say-so.

A preview is a separate Vercel deployment whose root is this folder, made on purpose. It is private only if that
project has Vercel Authentication (deployment protection) switched on; without it, anyone who has the preview link
can open it. `noindex` keeps search engines away but is not access control.
