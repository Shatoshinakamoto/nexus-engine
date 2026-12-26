# sites2: prototype for the next NEXUS Engine website

*Added 2026-12-22. Code: `sites2/` (templates in `sites2/src/`, tools in `sites2/tools/`). Commands:
[`commands/sites2-tools.md`](../commands/sites2-tools.md). Host settings:
[`configuration/sites2-vercel-json.md`](../configuration/sites2-vercel-json.md). Media and fonts:
[`files/sites2-media-provenance.md`](../files/sites2-media-provenance.md). Link allow-list and upload exclusions:
[`files/sites2-link-allowlist.md`](../files/sites2-link-allowlist.md).*

**Status: prototype.** It is not the live site and it is not deployed to production. The live site is still
[`site/`](./public-website.md) and this work does not change it.

## 1. Overview

`sites2/` is a design prototype for a new front of the public NEXUS Engine website. The existing site is a
reference site: thorough, but a first-time visitor has to read before they see anything. The prototype tries the
opposite order, the way product sites such as ltx.io do it: one statement, the product on screen at once, a
gallery of what the models make, then short proof points with a way to check each one.

It has three pages and a not-found page:

| Page | What it shows |
|---|---|
| Home (`index.html`) | The statement, the desktop app, the APIs and file formats NEXUS speaks, research features with a replay of a recorded run, six recorded test runs, design principles, three ways in |
| Models (`models/`) | What the native runtime runs, by kind: images (with a before/after slider against the reference picture), vision, speech (playable clips), listening, video, text, and a table of every model family with its status |
| NEXUS Desktop (`desktop/`) | A walk through seven views of the app, the safety defaults, how to build it from source, common questions |
| Not found (`404.html`) | A styled page with links back |

Only the layout idea is borrowed. The name, branding, words, pictures and code are NEXUS's own: no text, image,
style sheet or script of another site is used.

The rule the prototype is built around is the owner's standing rule for the public site: **show only what NEXUS
really does.** In practice:

- Every picture, screenshot and sound clip is a file from this repository with a recorded source
  (`sites2/assets/media/manifest.json`). Generated pictures and clips come from `HistoryTest/` run artifacts, and
  the build refuses a file whose SHA-256 differs from the one in that run's manifest.
- A claim with a test-run chip links to the run folder and shows the verdict written in that run's `RUN.md`. The
  verdict is read by the build, never typed into a page, so a run that is `partial` or `fail` is shown as such.
  Two are on the models page on purpose (a reference comparison filed as partial, and a caching method that lost
  too much quality).
- Every feature carries a status label: Shipped, Measured, Opt-in, Works slowly, Experimental, Planned or Negative
  result. Planned things (GPU for image and speech models, signed desktop installers) are labelled Planned and
  show no picture.
- Where there is nothing real to show, the page says so. The video section has no clip, and says why.

## 2. How it works

```mermaid
flowchart LR
  A[sites2/src/media.json] -->|media.py| B[assets/media/* + manifest.json]
  H[HistoryTest/runs/*/manifest.json, RUN.md] -->|digest and verdict| B
  H --> C
  T[sites2/src/*.mjs templates] -->|build.mjs| C[index.html, models/, desktop/, 404.html + .generated.json]
  F[sites2/src/facts.mjs fixed counts] --> C
  E[site/tools/ecosystem.json, the list all NEXUS sites share] -->|sister sites| C
  B --> C
  C -->|check.mjs, test-check.mjs, test-browser.cjs| D{all pass?}
  D -->|yes| E[commit; static files served as they are]
```

- **No framework and no build step on the host.** The pages are plain HTML written by `sites2/tools/build.mjs`
  from template functions in `sites2/src/` (JavaScript template literals; no template engine). The generated HTML
  is committed, as in `site/`.
- **Deterministic output.** No clock, commit id or random value goes into a page, and nothing is counted when a
  page is built. The two counts the pages quote ("2,800+ test runs", "220+ feature pages") are fixed lower
  bounds kept in `sites2/src/facts.mjs` (see "Counts the pages quote" below). `build.mjs --check` can therefore
  prove the committed pages match the templates, and `.generated.json` records each page's SHA-256.
- **One style sheet, two small scripts.** `assets/site.css` holds the design tokens (a dark theme that matches the
  desktop app, and a light theme), a fluid type scale and every component. `assets/theme.js` applies a stored
  theme choice before the page paints. `assets/site.js` runs the phone menu, the theme switch, the numbered tabs,
  the before/after sliders, the sideways list buttons, the replay of a recorded run and the copy buttons. Neither
  script makes a network request or builds HTML from a string.
- **Works without scripts.** With scripts off, every tab panel is shown in order, the menu is open, both pictures
  of a slider sit side by side and the recorded run is shown in full.
- **Fluid from 320 px to ultrawide.** The root font size grows gently with the screen and the layout is set in
  `rem`, so a 3440 px monitor gets a larger page, not a small one in the middle. Tables turn into cards on phones
  and upright tablets.
- **A jump lands on the section, not on the empty space above it.** The header bar stays at the top of the screen, so
  `html` has a scroll padding for it, and every section takes its own top padding off again with a negative
  `scroll-margin-top`. After a click on "Get the alpha" the whole note about the release and the download button are
  on one screen, from a 360 by 800 px phone up. `test-browser.cjs` jumps to every section of every page.
- **The sister sites come from the shared list.** The footer names NEXUS Database, NEXUS P2P Network and NEXUS P2P
  IDE with the names and addresses in `site/tools/ecosystem.json`, the one list from which all four NEXUS sites write
  their links to each other ([`files/site-ecosystem.md`](../files/site-ecosystem.md)). `build.mjs` reads it through
  that list's own validating loader, and `check.mjs` compares every page with it.
- **Brand drawing in code.** The pins around the hero screenshot and the closing ring are SVG drawn by
  `synapse()` and `halo()` in `sites2/src/lib.mjs` from a fixed seed, in the four colours of the NEXUS logo.

### Counts the pages quote (`sites2/src/facts.mjs`)

The home page and the footer quote two numbers about this repository. They are kept as fixed lower bounds in
`sites2/src/facts.mjs`, read by `build.mjs` (which prints each as `<number>+`) and by `check.mjs` (which counts
the real folders and fails if a bound is higher than the count, then reads the published pages and fails if a
`<number>+` label there is not one of the two bounds beside the thing it counts). The first version counted the
folders when the pages were built. Other work archives test runs all day, so on 2026-12-22, when the 2,700th run
was archived, `build.mjs --check` reported every committed page as out of date although nothing in `sites2/` had
changed.

| Entry | Value | What it counts | Why it is there | Asked for by | Added |
|---|---|---|---|---|---|
| `testRuns` | 2800 | Run folders in `HistoryTest/runs/` (2,840 on 2026-12-26, when it was raised from 2600) | The "2,800+ archived test runs" line on the home page and in the footer | The prototype's evidence section (this thread's design) | 2026-12-22 |
| `featurePages` | 220 | Markdown pages in `docs/features/` (224 on the day it was set) | The "220+ feature pages" line on the home page | The prototype's evidence section (this thread's design) | 2026-12-22 |

To raise a bound: edit the number, run `node sites2/tools/build.mjs`, then the checks in section 4, and commit
the file with the rebuilt pages. The last summary line of `check.mjs` prints both bounds beside the real counts.
A bound must be a whole number above zero and must never be above the real count; whoever reviews the change
approves it like any other change to the pages. Risk of getting it wrong: a bound that is too high would make
the site claim more evidence than exists (CWE-345), which is why `check.mjs` refuses it; a bound that is too low
only understates.

## 3. How it is secure

Threat model: the site is static and public. There are no accounts, no forms, no cookies and no server code, so
the assets to protect are the integrity of what visitors read (claims, pictures, links, download links), their
privacy, and the build inputs. Attackers to consider: a third-party host or script (there are none), a link that
sends visitors somewhere unintended, a tampered picture or page, a data file that carries markup, another site
framing these pages, and a build tool fed a hostile path.

| Threat | Control | Where | Standard |
|---|---|---|---|
| Script or style injected into a page | The pages have no inline script, no `<style>`, no `style` attribute and no event-handler attribute, so the policy `script-src 'self'; style-src 'self'` needs no exception. Every value from a data file is escaped | `src/lib.mjs` `esc`, `vercel.json`, checked by `check.mjs` | CWE-79, OWASP ASVS V14.4, OWASP Top 10 A03, NIST SI-10 |
| Third-party code or tracking | Fonts, pictures, sound, style and scripts are same-origin files. `connect-src 'none'`: a page cannot call any host. No analytics, no cookies | `vendor.mjs`, `vercel.json`, `test-browser.cjs` (fails on any request to another origin) | CWE-829, OWASP Top 10 A08, NIST SC-7, SA-9 |
| A link that leaves for an unexpected place | Outbound links must start with one of five allow-listed prefixes, use https and carry `rel="noopener noreferrer"`. A look-alike host is refused. The allow-list is written out in the checker: the shared list of sister sites says which links a page must have, never which it may have | `src/layout.mjs` `LINKS`, `check.mjs` | CWE-601, CWE-1022 |
| A sister site that moved or was renamed, still linked under its old name | The names and addresses are read from the list all NEXUS sites share, through its validating loader (https only, fixed hosts, public repositories only). `check.mjs` fails if a page lacks one of the sites or names it differently, or if the list cannot be read | `site/tools/ecosystem.json`, `build.mjs`, `check.mjs` | CWE-345, CWE-20, NIST CM-3 |
| A claim that does not match the evidence | A test-run chip can only name a run that exists; its verdict is read from the run. A media file must match its recorded SHA-256, and a run artifact must match the run's own manifest | `build.mjs`, `media.py`, `check.mjs` | CWE-345, NIST SI-7, AU-10 |
| A number on a page that the repository does not back | The two quoted counts are fixed lower bounds; `check.mjs` counts the real run folders and feature pages and fails if a bound is above the count or is not a whole number above zero, so the site can understate but not overstate. It also reads the published pages: every `<number>+` label must be one of the two bounds, beside the thing it counts | `src/facts.mjs`, `build.mjs`, `check.mjs` | CWE-345 |
| A visitor downloads a release with a known fault and is not told | Every "Get the alpha" button on every page leads to one section of the home page (`#get`). It names the known privacy fault of the published alpha 4 and the Linux version its runtime needs, with a link to the workaround, right above the only link to the release: on a screen too small for both, a visitor passes the note on the way to the button. The questions on the desktop page say the same. `check.mjs` fails if a page links the release without that note or before it, or names another release than the one it links to; `test-browser.cjs` checks what a visitor sees at seven screen sizes | `src/layout.mjs`, `src/pages/home.mjs`, `src/pages/desktop.mjs`, `check.mjs`, `test-browser.cjs` | CWE-345, CWE-200, NIST SI-2, SI-5 |
| Committed pages going out of date because of unrelated work | Nothing is counted at build time. `test-check.mjs` rebuilds in a copy of the repository that has 150 more test runs and 15 more feature pages and fails unless the pages are still up to date | `build.mjs`, `test-check.mjs` | NIST CM-3 |
| A page or picture changed after review | `.generated.json` and `assets/media/manifest.json` hold SHA-256 digests; `check.mjs` recomputes them | `check.mjs` | CWE-494, NIST SI-7, CM-3 |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY` | `vercel.json` | CWE-1021 |
| Content sniffing, referrer leaks, downgrade | `nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, HSTS, `Cross-Origin-Opener-Policy: same-origin`, a `Permissions-Policy` that switches off camera, microphone, location, payment and USB | `vercel.json` | CWE-693, NIST SC-8, SC-23 |
| Build files published by mistake | `.vercelignore` keeps `tools/`, `src/`, `.generated.json` and `README.md` off the host; the local server hides the same paths | `.vercelignore`, `serve.mjs` | CWE-538, NIST CM-7 |
| Path traversal in a tool | Every path read from a data file or request is resolved and must stay inside its base folder; run ids and file names match strict patterns | `build.mjs`, `check.mjs`, `media.py`, `serve.mjs` | CWE-22 |
| Hostile image file at build time | Pillow is told to accept PNG and JPEG only; size limits refuse decompression bombs | `media.py` | CWE-20, CWE-400, CWE-434 |
| Private data in a page | `check.mjs` refuses e-mail addresses, private network addresses and home-folder paths in anything published | `check.mjs` | CWE-200, CWE-532 |
| Stored theme value tampered with | Only the two strings `light` and `dark` are ever read from or written to storage | `assets/theme.js` | CWE-20 |
| Prototype mistaken for the public site | `noindex, nofollow` in the header and in each page; the footer says "Prototype" | `vercel.json`, `src/layout.mjs` | NIST CM-3 |
| Prototype published by accident on a Git push | `git.deploymentEnabled` is `false` in the host settings, and `check.mjs` fails if it is changed or removed | `vercel.json`, `check.mjs` | NIST CM-3 |
| The checker itself going soft | `test-check.mjs` breaks a copy of the site 58 ways and fails unless each is refused | `test-check.mjs` | NIST SSDF PW.8, SA-11 |

Accessibility is treated as part of correctness (WCAG 2.2 AA): a skip link, landmarks, one `h1` per page, headings
in order, text alternatives for every picture and a visible transcript for every sound clip, real `input
type="range"` sliders, native audio controls that never play by themselves, tabs that follow the WAI-ARIA pattern,
visible focus everywhere, colour pairs at 4.5:1 or better in both themes, and no motion when the system asks for
reduced motion.

Writing to these standards does not make the site certified against any of them; formal compliance needs an
assessment.

## 4. How to use it

```bash
# look at it (this computer only)
node sites2/tools/serve.mjs                # http://localhost:8090/

# after changing a template
node sites2/tools/build.mjs

# after changing the media list
python3 -I sites2/tools/media.py && node sites2/tools/build.mjs

# before every commit
python3 -I sites2/tools/media.py --check
node sites2/tools/build.mjs --check
node sites2/tools/check.mjs
node sites2/tools/test-check.mjs
node sites2/tools/test-browser.cjs         # needs Playwright with Chromium
```

To add a claim with evidence, cite the run id in the template with `evidence('<run folder name>')`; the build
fails if the run does not exist. To add a picture, add an item to `sites2/src/media.json` naming a file in this
repository and, for a test artifact, its run; then add its row to
[`files/sites2-media-provenance.md`](../files/sites2-media-provenance.md).

### When a new release is published

The pages link to one release and say what a visitor must know before using it, so the link and the words change
together. `check.mjs` fails while they disagree. Go through these places:

| Place | What it says about alpha 4 |
|---|---|
| `src/layout.mjs`, `LINKS.release` | The link behind "Download from GitHub". The "Get the alpha" buttons lead to the section that holds it, so they need no change |
| `src/layout.mjs`, the announcement line | "Alpha 4", for which systems it is published, and that it is unsigned |
| `src/pages/home.mjs`, "Local by default" | That the published alpha 4 has one known exception (a link to the next row) |
| `src/pages/home.mjs`, the sentence under the heading of the download section | For which computers there is a file: Windows and Linux on x86-64, macOS on Apple chips only |
| `src/pages/home.mjs`, the note above "Download from GitHub" (its id `alpha-4`, the links to that id and the button's `aria-describedby`) | Its privacy fault with a link to the workaround ([`local-only-http.md`](local-only-http.md)), and that its Linux runtime needs glibc 2.43 or newer, which Ubuntu 26.04 has and Ubuntu 24.04 does not |
| `src/pages/desktop.mjs`, questions 1 to 3 | The same three facts, in more words |
| `src/pages/models.mjs`, the list under "Pictures from text" | That the fast SD-Turbo kernels are newer than alpha 4 (they came to `main` on 2026-12-22) |

Before removing a warning, check the new files themselves: `readelf -V <program> | grep -o 'GLIBC_[0-9.]*' | sort -Vu
| tail -1` prints the newest glibc version a Linux program asks for, and the security log says which release holds
the fix.

Publishing is manual and needs the owner's approval. There is no automatic deployment: no Vercel project has
`sites2/` as its root, and `sites2/vercel.json` switches automatic Git deployments off for any project that is
pointed at it later. A preview link is private only if that project has Vercel Authentication switched on. See
[`configuration/sites2-vercel-json.md`](../configuration/sites2-vercel-json.md).

## 5. Dependencies

Nothing third-party runs in the browser except two font files.

| Name | Pinned version | Purpose | Shipped to visitors | Advisory check (2026-12-22) |
|---|---|---|---|---|
| `@fontsource-variable/inter` (npm) | 5.3.2, integrity hash in `sites2/tools/package-lock.json` | Body font, one latin-subset variable `.woff2` copied by `vendor.mjs`. OFL-1.1 | The font file and its licence only | OSV.dev query: no advisories |
| `@fontsource-variable/space-grotesk` (npm) | 5.3.1, integrity hash in the lockfile | Display font, same handling. OFL-1.1 | The font file and its licence only | OSV.dev query: no advisories |
| Pillow (PyPI) | 13.0.0, all 83 release-file hashes in `sites2/tools/requirements.txt` | `media.py`: read PNG/JPEG, write WebP/PNG copies | No (build time) | One open advisory with no fixed release: GHSA-rr9w-vmjp-9cg9 / CVE-2026-137940 (CWE-190, moderate; EPSS 0.2 %; not in CISA KEV). Not reachable here: `media.py` never imports `ImageMath` and opens PNG and JPEG only. Accepted risk, see `SECURITY-LOG.md` 2026-12-22 |
| Playwright with Chromium | whatever the test environment provides | `test-browser.cjs` only | No (test time) | Not a repository dependency; not pinned here |
| Node.js | 22 or newer | Tools | No | n/a |

The check was a live lookup against OSV.dev, the PyPI advisory feed, FIRST EPSS and the CISA KEV catalogue on
2026-12-22. It says nothing about advisories published later; re-run the commands in section 7 of
[`commands/sites2-tools.md`](../commands/sites2-tools.md).

## 6. Limitations and known risks

- **It is a prototype.** Three pages, not a replacement for the documentation in `site/`. Deep links (docs,
  tutorials, API reference, test history) go to the published docs site.
- **Evidence chips link to `main` on GitHub.** A run cited here must be on `main` for the link to work.
  `check.mjs` verifies the path in the working tree, not on GitHub.
- **Numbers are from specific machines.** Most timings are from a four-core cloud CPU, the largest-model runs
  from a 96 GB desktop; each chip's run says which. They are not promises for other hardware.
- **No GPU numbers.** Image, speech and vision models run on the CPU today, so the timings are long. The pages
  say so and label GPU support Planned.
- **Desktop screenshots are the tracked ones in `docs/screenshots/`**, captured from the running app on Linux.
  They are not tied to a `HistoryTest/` run manifest; the provenance manifest records that
  (`source_checked_against_run_manifest: false`).
- **The app has moved on a little since those screenshots.** They were added on 2026-12-09 (commit `b253fe14`), and
  the desktop page gives that date. The picture of the Runtime view, for example, still shows an "IDE / ADE" entry
  marked "Soon"; that view exists now and is marked Experimental. When new screenshots come into
  `docs/screenshots/`, run `media.py`, look at each picture, change the date in `sites2/src/pages/desktop.mjs` and
  rebuild. No checker knows the date a picture was taken.
- **Vision test photos are not shown.** They are not kept in the repository, so the vision section shows the
  recorded answers as text.
- **Contrast is checked two ways, neither complete.** Token pairs are computed exactly; rendered text is computed
  from colours, which cannot judge gradient-filled headlines or labels over pictures (those are skipped and were
  reviewed by eye).
- **Pillow has one open advisory** (section 5). Mitigated by the PNG/JPEG allow-list; update when a fix ships.
- **Not checked on a host or on real devices.** No deployment was made, so the headers were tested as the local
  preview server sends them, not as Vercel does, and the `git.deploymentEnabled` setting has not been tried on a
  real project. Sizes from 320 to 3440 px were emulated in Chromium; Firefox,
  Safari, real phones and a screen-reader session with a person have not been tried.
- **Four kinds of outside files can still make the pages out of date.** The recorded chat in
  `site/content/transcripts/inject-chat*.json`, the desktop screenshots in `docs/screenshots/`, the `RUN.md`
  verdict of each cited test run and the shared list of NEXUS sites belong to other work. If one of them changes, `build.mjs --check` or
  `media.py --check` reports the pages or media as out of date until they are rebuilt. That is intended: a page
  must show what its source now says. These checks are not part of GitHub Actions, so they cannot turn other
  work red; they are found the next time someone runs the checks in section 4.
- **The quoted counts are lower bounds, kept by hand.** They stay true while the two folders only grow. If test
  runs or feature pages were ever removed below a bound, `check.mjs` would fail until the bound is lowered.
- **The look-alike-host check is a prefix test.** It is safe because every allow-listed prefix ends in `/` or is
  a full repository path; keep new entries that way.
- **The footer leads to drawings whose numbers are examples.** On 2026-12-22 most labs in the live site's Visual Lab
  still showed numbers that were chosen for the drawing, not measured, so the link reads "Visual Lab (example
  numbers)". The labs are being rebuilt from the code in other work. When that is finished, take the words out of
  `src/layout.mjs`.
- **The build steps were tried on Linux only** (Ubuntu 24.04, section 8). The commands need no `make`, so they can be
  typed on Windows and macOS too, but nobody has followed the page there yet. The chip beside the steps names the
  system they were tried on.
- **The warnings about alpha 4 are kept by hand.** `check.mjs` makes sure they are about the release the pages link
  to. It cannot know whether that release has a fault nobody has written down yet.
- **On a very small phone, or a phone held sideways, the download button is below the screen after the jump.** The note
  stands above it and is seen first; the button follows after a short scroll (320 by 568 and 844 by 390 px).

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `build.mjs: evidence run not found in HistoryTest: ...` | A template cites a run folder that is not in `HistoryTest/runs/` | Correct the id, or archive the run first |
| `build.mjs: no readable verdict in <run>/RUN.md` | The cited run has no `## Verdict:` line the build understands | Cite a run recorded with `scripts/history_test.py` |
| `build.mjs --check` prints `stale: sites2/...` | A template or a cited run changed, or a page was edited by hand | `node sites2/tools/build.mjs` and commit the pages |
| `build.mjs --check` prints `stale: sites2/...` after a merge, and nobody changed `sites2/` | An outside source changed: the recorded chat in `site/content/transcripts/`, or the verdict of a cited run | Rebuild and review the difference before committing it |
| `check.mjs`: `says N or more test runs, but HistoryTest/runs/ has M` (or the same for feature pages) | A bound in `src/facts.mjs` is above the real count | Lower the bound to a number at or below the count, then rebuild |
| `check.mjs`: `does not link <name> at <address>, as the list all NEXUS sites share does`, or `build.mjs --check` prints `stale: sites2/...` after `site/tools/ecosystem.json` changed | A sister site was renamed, moved or added in the shared list | `node sites2/tools/build.mjs`. For a new address, add it to `ALLOWED_PREFIXES` in `check.mjs` and to `files/sites2-link-allowlist.md` first |
| `build.mjs: site/tools/ecosystem.json and LINKS in sites2/src/layout.mjs name different places for NEXUS Engine` | The live site or the repository moved, and only one of the two files was changed | Correct the one that is out of date, and `DOCS_SITE` and `REPO_URL` in `check.mjs` |
| `build.mjs: ecosystem.json: ...` | The shared list is not valid; the text names the field | Correct the list as described in [`files/site-ecosystem.md`](../files/site-ecosystem.md) |
| `build.mjs: a lower bound in sites2/src/facts.mjs is not a whole number above zero` | A typo in `src/facts.mjs` | Write a whole number above zero |
| `check.mjs`: `quotes "N+" for something that has no lower bound in src/facts.mjs` | New text on a page has a number followed by a plus sign, and nothing checks that number | Say it without the plus sign, or add a bound for it to `src/facts.mjs` and to the count check in `check.mjs` |
| `check.mjs`: `does not match its SHA-256 in .generated.json` | A generated page was edited by hand | Change the template and rebuild |
| `check.mjs`: `link to a place that is not on the allow-list` | A new outbound link | Use an existing destination, or add the prefix in `src/layout.mjs` and `tools/check.mjs` and record it in `files/sites2-link-allowlist.md` |
| `media.py`: `... does not match the SHA-256 in the manifest of run ...` | The artifact is not the archived one | Do not publish it; find the right file or record a new run |
| `test-browser.cjs` exits 3 | Playwright is not installed in this environment | Run it where Playwright with Chromium is available |
| A page looks unstyled when opened from the file system | The pages expect to be served (root-relative 404 links, policy headers) | Use `node sites2/tools/serve.mjs` |
| Fonts fall back to system fonts | `assets/fonts/` is missing | `cd sites2/tools && npm ci --ignore-scripts && node vendor.mjs` |

## 8. Test evidence

The runs were made in the cloud container on 2026-12-22, and the rows marked "Second day" on 2026-12-26, on the
files added with this page. The first six rows are the runs made when the site was built; the rows marked
"Follow-up" were made after `vercel.json` gained
`git.deploymentEnabled: false`; the rows marked "After a merge" were made when `main` was merged into the
branch, up to the merge of `main` at `a4f105ab`. One of those failed and found a fault in the prototype, which
the row after it shows fixed. Later merges are checked with the same commands and archived under the area
`sites2-merge-checks` (listed in the generated index in [`HistoryTest/README.md`](../../HistoryTest/README.md));
they get a row here only when they find something. The rows marked "Corrected statements" belong to the comparison
of the pages with the source later on the first day. Past runs are never rewritten, so all of them are kept.

| What | Result | Run |
|---|---|---|
| Media, build and static checks (`media.py --check`, `build.mjs --check`, `check.mjs`) | pass: 3 of 3 commands, 12,767 single checks in `check.mjs` | [`2026-12-22_113259Z_sites2-static_ec0ad64`](../../HistoryTest/runs/2026-12-22_113259Z_sites2-static_ec0ad64/RUN.md) |
| The checker refuses broken copies of the site (`test-check.mjs`) | pass: 43 of 43 (1 clean copy accepted, 42 broken copies refused) | [`2026-12-22_113319Z_sites2-checker_ec0ad64`](../../HistoryTest/runs/2026-12-22_113319Z_sites2-checker_ec0ad64/RUN.md) |
| Headless Chromium from 320 to 3440 px: headers, layout, keyboard, both themes, no script, reduced motion (`test-browser.cjs`), with eight small screenshots | pass: 127 of 127 | [`2026-12-22_113332Z_sites2-browser_ec0ad64`](../../HistoryTest/runs/2026-12-22_113332Z_sites2-browser_ec0ad64/RUN.md) |
| Dependency advisories (OSV for the three pinned packages, `npm audit`) | partial: fonts and `npm audit` clean; Pillow 13.0.0 has one open advisory with no fixed release, accepted (section 5) | [`2026-12-22_114102Z_sites2-deps_ec0ad64`](../../HistoryTest/runs/2026-12-22_114102Z_sites2-deps_ec0ad64/RUN.md) |
| Repository docs, roadmap inventory and suite checks with the new pages (`docs-tests.py`, `run_e2e.py --validate-suite`, inventory, coverage audit, tier-1 F-20) | partial: every check that covers the sites2 pages passes; the roadmap index check reports five pages from other work on `main`, and one tier-1 test needs a compiled binary that is not built in the cloud container | [`2026-12-22_114512Z_sites2-docs_ec0ad64`](../../HistoryTest/runs/2026-12-22_114512Z_sites2-docs_ec0ad64/RUN.md) |
| Secret scan (gitleaks 8.30.1) over `sites2/`, the five docs pages and the run folders above | pass: 11 targets, no leaks | [`2026-12-22_114641Z_sites2-secret-scan_ec0ad64`](../../HistoryTest/runs/2026-12-22_114641Z_sites2-secret-scan_ec0ad64/RUN.md) |
| Follow-up, automatic Git deployments off in `vercel.json`: media, build and static checks again | pass: 3 of 3 commands, 12,768 single checks in `check.mjs` | [`2026-12-22_120304Z_sites2-static_74d2846`](../../HistoryTest/runs/2026-12-22_120304Z_sites2-static_74d2846/RUN.md) |
| Follow-up: the checker refuses broken copies, now including one with automatic deployment switched on and one with the setting removed | pass: 45 of 45 (1 clean copy accepted, 44 broken copies refused) | [`2026-12-22_120307Z_sites2-checker_74d2846`](../../HistoryTest/runs/2026-12-22_120307Z_sites2-checker_74d2846/RUN.md) |
| Follow-up: the browser suite again, because the preview server reads its headers from the changed `vercel.json` | pass: 127 of 127 | [`2026-12-22_120147Z_sites2-browser_74d2846`](../../HistoryTest/runs/2026-12-22_120147Z_sites2-browser_74d2846/RUN.md) |
| Follow-up: repository docs, roadmap inventory and suite checks after `main` linked the five pages from other work | pass: 7 of 7 commands; the roadmap index check now passes (the tier-1 tests that need a compiled binary are not part of this run) | [`2026-12-22_120846Z_sites2-docs_74d2846`](../../HistoryTest/runs/2026-12-22_120846Z_sites2-docs_74d2846/RUN.md) |
| Follow-up: secret scan (gitleaks 8.30.1) over `sites2/`, the docs pages and the four follow-up run folders | pass: 11 targets, no leaks | [`2026-12-22_120926Z_sites2-secret-scan_74d2846`](../../HistoryTest/runs/2026-12-22_120926Z_sites2-secret-scan_74d2846/RUN.md) |
| After a merge of `main` (at `fe9c163e`, then at `2b776ccb`): site, checker, docs and suite checks | partial, both runs: 10 of 11 commands; the roadmap index check failed for three pages that `main` had brought in (linked on `main` since) | [`2026-12-22_121635Z_sites2-merge-checks_9596849`](../../HistoryTest/runs/2026-12-22_121635Z_sites2-merge-checks_9596849/RUN.md), [`2026-12-22_121958Z_sites2-merge-checks_e0c67ad`](../../HistoryTest/runs/2026-12-22_121958Z_sites2-merge-checks_e0c67ad/RUN.md) |
| After a merge of `main` (at `d3b16b64`): the same checks. **This run found a fault:** `build.mjs --check` reported every page as out of date, because the builder counted the folders in `HistoryTest/runs/` and the count had reached 2,700 | fail: 10 of 11 commands. The record's own result text and counts are wrong (they were written before the commands ran); its dated note gives what the log shows | [`2026-12-22_123232Z_sites2-merge-checks_4983143`](../../HistoryTest/runs/2026-12-22_123232Z_sites2-merge-checks_4983143/RUN.md) |
| After the fix (fixed lower bounds in `src/facts.mjs`, the count check, seven new checker tests) and a merge of `main` (at `a4f105ab`): every check, the full unit test discovery and the conflict-marker check | pass: 13 of 13 commands; 12,778 single checks in `check.mjs`; `test-check.mjs` 52 of 52; 220 unit tests (6 skipped); the browser suite was not run again because no served file changed | [`2026-12-22_125048Z_sites2-merge-checks_28ca26e`](../../HistoryTest/runs/2026-12-22_125048Z_sites2-merge-checks_28ca26e/RUN.md) |
| Corrected statements: the four build steps of the desktop page, typed into an empty folder until the app was open with both engine programs running. **It found one missing instruction** (the setup must be told which folder the engine is in), which the page has now | pass: 7 of 7 checks; the times, the disk space and the memory on the page are from this run | [`2026-12-22_173818Z_sites2-build-steps_b0c9cb1`](../../HistoryTest/runs/2026-12-22_173818Z_sites2-build-steps_b0c9cb1/RUN.md) |
| Corrected statements: every quick check on the corrected pages, with the merge of `main` at `bddc814b` (now with the check for plain-HTTP addresses that the js job runs) | pass: 17 of 17 commands, 12,915 single checks in `check.mjs`, `test-check.mjs` 57 of 57 | [`2026-12-22_180005Z_sites2-merge-checks_5abb68b`](../../HistoryTest/runs/2026-12-22_180005Z_sites2-merge-checks_5abb68b/RUN.md) |
| Corrected statements: the browser suite, which now also clicks every download button on a laptop and a phone screen | pass: 133 of 133 | [`2026-12-22_180042Z_sites2-browser_5abb68b`](../../HistoryTest/runs/2026-12-22_180042Z_sites2-browser_5abb68b/RUN.md) |
| Corrected statements, second round (which computers the download is for, how long a picture takes): the same browser suite. **It found a fault:** the longer note under the download button ended 12 px below a 390 px phone's screen, because every jump to a section left too much empty space above it | fail: 130 of 133 | [`2026-12-22_190408Z_sites2-browser_178f0dc`](../../HistoryTest/runs/2026-12-22_190408Z_sites2-browser_178f0dc/RUN.md) |
| After the fix (sections start just below the header bar, shorter words): the browser suite with 12 more checks, for every jump on every page and for the note on two more screen sizes | pass: 145 of 145 | [`2026-12-22_190757Z_sites2-browser_dc64a43`](../../HistoryTest/runs/2026-12-22_190757Z_sites2-browser_dc64a43/RUN.md) |
| Second day: the browser suite with the note above the download button, so that a screen too small for both shows the note first | pass: 148 of 148 | [`2026-12-26_123049Z_sites2-browser_ad672e2`](../../HistoryTest/runs/2026-12-26_123049Z_sites2-browser_ad672e2/RUN.md) |
| Second day, after the merge of `main` at `fcc34471` (218 commits) and the corrected desktop page: the browser suite again | pass: 148 of 148 | [`2026-12-26_123855Z_sites2-browser_b1c5837`](../../HistoryTest/runs/2026-12-26_123855Z_sites2-browser_b1c5837/RUN.md) |
| Second day, the same state: every quick check, now with the workflow-v1 schema check that GitHub Actions gained | partial: 17 of 18 commands; 12,949 single checks in `check.mjs`, `test-check.mjs` 61 of 61. The docs index check found a page from `main` that no index named; it is linked since | [`2026-12-26_124227Z_sites2-merge-checks_dd6b0e8`](../../HistoryTest/runs/2026-12-26_124227Z_sites2-merge-checks_dd6b0e8/RUN.md) |

Not tested: a deployment on the host (none was made), real phones and tablets (sizes were emulated in Chromium
only), Firefox and Safari, and a screen reader session with a person. These are listed in section 6.
