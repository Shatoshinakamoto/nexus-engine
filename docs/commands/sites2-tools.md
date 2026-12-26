# sites2 tools: `build.mjs`, `check.mjs`, `serve.mjs`, `vendor.mjs`, `media.py`, `test-check.mjs`, `test-browser.cjs`

*Added 2026-12-22. Code: `sites2/tools/`. Feature page: [`features/sites2-prototype.md`](../features/sites2-prototype.md).
Host settings: [`configuration/sites2-vercel-json.md`](../configuration/sites2-vercel-json.md). Media list:
[`files/sites2-media-provenance.md`](../files/sites2-media-provenance.md). Link allow-list:
[`files/sites2-link-allowlist.md`](../files/sites2-link-allowlist.md).*

The sites2 prototype is static files built and checked by seven small scripts. None needs root or administrator
rights (run them as an ordinary user), none reads a secret, and none contacts the network when it runs: the only
listener is `serve.mjs`, on loopback, and `test-browser.cjs` starts that same server for itself.

| Script | Purpose | Network | Writes |
|---|---|---|---|
| `build.mjs` | Renders the page templates into the committed HTML | none | `sites2/index.html`, `models/index.html`, `desktop/index.html`, `404.html`, `.generated.json` |
| `check.mjs` | Static checks of everything that would be published | none | nothing |
| `serve.mjs` | Serves `sites2/` on loopback with the host's response headers | listens on `127.0.0.1` / `localhost` only | nothing |
| `vendor.mjs` | Copies the two pinned web fonts and their licences | none | `sites2/assets/fonts/` |
| `media.py` | Makes the web copies of pictures, screenshots and sound clips and records where each came from | none | `sites2/assets/media/` |
| `test-check.mjs` | Proves `check.mjs` refuses broken copies of the site | none | a scratch folder in the system temp folder, removed at the end |
| `test-browser.cjs` | Opens the site in headless Chromium and tests layout, keyboard use, no-script and reduced-motion behaviour | loopback only | optional JSON and screenshots where you ask |

Requirements: Node.js 22 or newer. `media.py` needs Python 3.11 or newer with Pillow installed from
`sites2/tools/requirements.txt`. `test-browser.cjs` needs Playwright with Chromium in the test environment.
`vendor.mjs` needs the two font packages: `cd sites2/tools && npm ci --ignore-scripts` (`npm ci` verifies the
lockfile integrity hashes; `--ignore-scripts` stops any package install script from running).

## 1. `build.mjs`

```text
node sites2/tools/build.mjs [--check]
```

| Flag | Short form | Argument | Default | Meaning | Security note |
|---|---|---|---|---|---|
| `--check` | none | none | off | Write nothing. Exit 1 if a page on disk differs from what the templates would produce | Read-only; use it in review and CI to prove the committed pages match the sources (NIST CM-3) |

Any other argument is refused (exit 2). Environment variables read: none.

Exit codes: `0` pages written, or up to date with `--check`; `1` a page is stale (`--check`) or the build failed
(the message names what was missing: an unknown media id, a test run that is not in `HistoryTest/`, a run with no
readable verdict, a recorded transcript that changed shape, a count in `src/facts.mjs` that is not a whole
number above zero, or a shared list of NEXUS sites that is not valid or names another address or repository for the
engine than `src/layout.mjs` does); `2` unknown argument.

Output: one line per file written with its size, then `build.mjs: 4 pages; N test runs cited`.

Reads, all inside the repository: `sites2/src/`, `sites2/assets/media/manifest.json`,
`HistoryTest/runs/<run>/RUN.md` for each cited run, `site/content/transcripts/inject-chat*.json` and
`site/tools/ecosystem.json` (the names and addresses of the sister sites in the footer, read through the validating
loader in `site/tools/ecosystem.mjs`; see [`files/site-ecosystem.md`](../files/site-ecosystem.md)). The two counts
the pages quote come from `sites2/src/facts.mjs` as fixed lower bounds; nothing is counted when the pages are
built, so the pages do not change when other work adds a test run or a feature page.

```bash
node sites2/tools/build.mjs            # basic: write the pages
node sites2/tools/build.mjs --check    # common: prove the committed pages are current
node sites2/tools/build.mjs && git diff --stat sites2/   # advanced: see what a template change did to the pages
```

## 2. `check.mjs`

```text
node sites2/tools/check.mjs
```

No flags; any argument is refused (exit 2). Environment variables read: none.

Exit codes: `0` every check passed; `1` at least one failed (each printed as `FAIL <file>: <what>`); `2` an
argument was given.

What it checks:

| Area | Check | Standard |
|---|---|---|
| Policy | No inline `<script>`, no `<style>`, no `style` attribute, no event-handler attribute, no script-scheme URL, no `<iframe>`, `<object>`, `<embed>`, `<form>` or `<base>`, no meta refresh, no HTML comment | CWE-79, OWASP ASVS V14.4 |
| Assets | Scripts, styles, fonts, pictures and sound are same-origin files that exist; the style sheet has no `@import` and no remote `url()` | CWE-829 |
| Scripts | `assets/*.js` do not use `eval`, `new Function`, `innerHTML`, `document.write`, `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `sendBeacon`, dynamic `import()` or cookies | CWE-79, CWE-95, CWE-918 |
| Links | Internal links and `#fragment` targets exist and are published files. Outbound links start with an allow-listed prefix and carry `rel="noopener noreferrer"`. A docs-site link has a page behind it in `site/`. A GitHub `blob/main` or `tree/main` link points at a path in this repository | CWE-601, CWE-1022, CWE-22 |
| Sister sites | Every page links each other NEXUS site in `site/tools/ecosystem.json` with the name and address given there, and that list names this repository's own site and source. A list that cannot be read or is not valid fails. The list cannot add a place to the allow-list | CWE-345, CWE-601, NIST CM-3 |
| Claims | The two counts the pages quote (`src/facts.mjs`) are whole numbers above zero and are not higher than the number of run folders in `HistoryTest/runs/` and of pages in `docs/features/` (names are counted, no file is read). Every `<number>+` label in the text of a published page is one of the two, beside the thing it counts (a number after a dot, such as a version, is left alone) | CWE-345 |
| Release | All links to a release name the same one, and every "alpha <number>" in the text of a page is that release. The pages warn about the download they link to, so a new release cannot be linked while the words still describe the old one. Each release link names the note with that warning (`aria-describedby="alpha-<number>"`) and comes after it on the page, so no download button skips it, on the smallest phone either, and a screen reader reads it with the button | CWE-345, NIST SI-5, WCAG 1.3.1 |
| Integrity | Each page matches its SHA-256 in `.generated.json`; each media file matches its SHA-256 in the provenance manifest; no unrecorded file sits in `assets/media/` | CWE-345, CWE-494, NIST SI-7 |
| Privacy | No e-mail address, private network address or home-folder path in pages, style sheet or scripts | CWE-200, CWE-532 |
| Structure | One `h1`, no skipped heading level, unique ids, ARIA references resolve, balanced tags, title, description, `lang`, a viewport that allows zoom, `type="button"` on buttons | WCAG 2.2 1.3.1, 2.4.6, 4.1.2, 1.4.4 |
| Media | Every `<img>` has `alt`, `width` and `height`; every sound clip has controls, no autoplay and a transcript in the manifest | WCAG 2.2 1.1.1, 1.2.1, 1.4.2 |
| Colour | Each text colour token reaches 4.5:1 on each background token in the dark theme and in both copies of the light theme; brand colours reach 3:1; the two light blocks agree | WCAG 2.2 1.4.3 |
| Host | `vercel.json` has every required header, the exact policy directives, no unsafe or wildcard source, HSTS of a year or more, `noindex`, automatic Git deployments off (`git.deploymentEnabled` is `false`), no rewrite, redirect, function or build command; `.vercelignore` keeps the build files off the host | CWE-693, CWE-1021, CWE-538, NIST CM-3 |
| Layout of the folder | Nothing unexpected at the top level of `sites2/`; each page under 300 KiB | NIST CM-7 |

Output: a five-line summary (pages, media size and number of checks; the faintest colour pair; the two quoted
counts, how often the pages quote each, and the real counts; the sister sites every page must link; the release the
pages link to and how often they name it) and `all checks passed`, or the list of failures on standard error.

```bash
node sites2/tools/check.mjs                                   # basic
node sites2/tools/build.mjs --check && node sites2/tools/check.mjs   # common: before a commit
node sites2/tools/check.mjs 2>&1 | grep '^FAIL'               # advanced: only the failures
```

## 3. `serve.mjs`

```text
node sites2/tools/serve.mjs [--port 8090] [--host 127.0.0.1]
```

| Flag | Short form | Argument | Default | Allowed | Meaning | Security note |
|---|---|---|---|---|---|---|
| `--port` | none | integer | `8090` | 1024 to 65535 | TCP port | Ports under 1024 are refused, so root is never needed (CWE-250) |
| `--host` | none | name | `127.0.0.1` | `127.0.0.1`, `localhost` | Listen address | Anything else is refused (exit 2): the server is never reachable from another machine (NIST SC-7). There is no flag that widens this |

Exit codes: `0` stopped with Ctrl-C; `1` the port is in use; `2` bad argument. Environment variables read: none.

Only `GET` and `HEAD` are answered (`405` otherwise). `tools/`, `src/`, `README.md`, dot-files and any path that
leaves `sites2/` get the site's own 404 page. Responses carry the headers of `sites2/vercel.json` (without HSTS,
which means nothing over plain HTTP on loopback) plus `Cache-Control: no-store`. A folder path without a trailing
slash is redirected with `308`, as on the host. Single byte ranges are answered so sound clips can seek.

```bash
node sites2/tools/serve.mjs                    # basic: http://localhost:8090/
node sites2/tools/serve.mjs --port 9000        # common: another port
curl -sI http://127.0.0.1:8090/ | grep -i content-security-policy   # advanced: read the policy as served
```

## 4. `vendor.mjs`

```text
cd sites2/tools && npm ci --ignore-scripts && node vendor.mjs
```

No flags. Environment variables read: none. Exit codes: `0` copied; `1` an installed package is not the pinned
version, or a font file does not start with the `wOF2` signature.

It copies one latin-subset variable font file and the licence text from each of
`@fontsource-variable/inter` and `@fontsource-variable/space-grotesk` into `sites2/assets/fonts/`, and writes
`VERSION` with the package versions and the SHA-256 of every copied file. No script or style sheet of either
package is used. Third-party command used: `npm ci` with `--ignore-scripts` (documented at
<https://docs.npmjs.com/cli/commands/npm-ci>); do not replace it with `npm install`, which may change the lockfile.

## 5. `media.py`

```text
python3 -I sites2/tools/media.py [--check]
```

| Flag | Short form | Argument | Default | Meaning | Security note |
|---|---|---|---|---|---|
| `--check` | none | none | off | Write nothing. Exit 1 if a web copy or the manifest differs from what would be written | Read-only |
| `--help` | `-h` | none | off | Print usage | none |

`-I` is Python's isolated mode: it ignores `PYTHON*` environment variables and the current folder on the import
path, so a file planted next to the script cannot be imported (CWE-427). Environment variables read: none.

Exit codes: `0` done or up to date; `1` a check failed (the message names the item); `2` bad arguments.

For each item in `sites2/src/media.json` it reads the source file, takes its SHA-256, compares that with the
`manifest.json` of the named `HistoryTest/` run when there is one, writes the web copy and records source, digests,
size and dimensions in `sites2/assets/media/manifest.json`. Pictures are decoded as PNG or JPEG only and refused
above 4096 px a side or 16 megapixels; copied files are limited to 2 MiB.

```bash
python3 -I sites2/tools/media.py           # basic: write the copies
python3 -I sites2/tools/media.py --check   # common: before a commit
python3 -m venv .venv-sites2 && .venv-sites2/bin/python -m pip install --require-hashes --only-binary :all: -r sites2/tools/requirements.txt \
  && .venv-sites2/bin/python -I sites2/tools/media.py --check   # advanced: with the pinned Pillow in its own environment
```

Third-party flags used above: `pip install --require-hashes` (refuse any file whose hash is not listed) and
`--only-binary :all:` (never run a package's build script); see <https://pip.pypa.io/en/stable/cli/pip_install/>.

## 6. `test-check.mjs` and `test-browser.cjs`

```text
node sites2/tools/test-check.mjs
node sites2/tools/test-browser.cjs [--json FILE] [--shots DIR]
```

`test-check.mjs` takes no flags (exit 2 if one is given). It copies `sites2/` to a scratch folder made with
`mkdtemp`, links the rest of the repository beside it, breaks the copy 58 different ways (one at a time) and runs
the copied `check.mjs` on each. Two more cases change the repository around the copy. One gives the copied
`build.mjs --check` a repository with 150 more test runs and 15 more feature pages (folders and files made in the
scratch folder) and expects the committed pages to be reported as up to date. The other renames a sister site in a
copy of `site/tools/ecosystem.json` and expects `build.mjs --check` to call the pages out of date and `check.mjs` to
name the site that is missing. Exit codes: `0` the clean copy passed, every broken copy was refused with the expected
message, the pages stayed up to date in the first case and the new name was noticed in the second; `1` otherwise. The real `sites2/` and the rest of the repository are
never written.

`test-browser.cjs`:

| Flag | Short form | Argument | Default | Meaning | Security note |
|---|---|---|---|---|---|
| `--json` | none | file path | none | Also write the results as JSON | The file holds check names and page facts only |
| `--shots` | none | existing folder | none | Save 17 screenshots (PNG) at phone, tablet, laptop, desktop and ultrawide sizes | File names come from a fixed list in the script, never from input (CWE-22) |

Exit codes: `0` every check passed; `1` at least one failed; `2` bad argument; `3` Playwright or the preview server
could not be started. Environment variables read: none.

It starts `serve.mjs` on a free loopback port and checks, in headless Chromium: the policy and other headers as
served; that build files and paths outside the site are not served; no sideways scrolling, every picture loading
and no browser error, policy violation or outside request on each page at 320, 390, 768, 1024, 1440, 1920, 2560
and 3440 px; rendered text contrast in both themes; the skip link; visible focus; the theme switch (including a
tampered stored value); tabs with arrow, Home and End keys; the before/after slider from the keyboard; sound
clips; the copy button; the phone menu with Escape; tap-target sizes; that every "Get the alpha" button brings the
link to the release and the whole note on what to know first onto the screen together (1440 by 900, 1280 by 720, 390
by 844 and 360 by 800), and that on smaller screens the note comes first (320 by 568, 375 by 667 and a phone held
sideways, 844 by 390); that a jump to any section of a page shows it from its beginning, with its content between 8
and 64 px below the header bar; every page with scripts switched off; every page with reduced motion; and the
not-found page at depth.

The checks that only look at one freshly opened page (widths, contrast, download buttons, jumps, scripts off, reduced
motion) run side by side, up to four at a time and never more than the computer has cores, and are reported in a
fixed order. The keyboard and animation checks run alone, so a busy computer does not disturb them. On the four-core
cloud machine the whole suite takes about a minute and three quarters; one after the other it took six and a half.

```bash
node sites2/tools/test-check.mjs                                  # basic
node sites2/tools/test-browser.cjs                                # common: the whole browser suite (less than two minutes)
mkdir -p /tmp/shots && node sites2/tools/test-browser.cjs --json /tmp/browser.json --shots /tmp/shots   # advanced: results and screenshots
```

## 7. Dependency checks

Run these to repeat the advisory lookups recorded in the feature page (they contact public vulnerability
databases, so they need network access; they send package names and versions only):

```bash
cd sites2/tools && npm ci --ignore-scripts && npm audit --audit-level=low
curl -sS -X POST -H 'Content-Type: application/json' \
  -d '{"package":{"name":"pillow","ecosystem":"PyPI"},"version":"13.0.0"}' https://api.osv.dev/v1/query
pip-audit --require-hashes -r sites2/tools/requirements.txt
gitleaks detect --no-git --source sites2
```

## 8. Flags to be careful with

There is no flag in these tools that turns a check off, widens the listener or skips verification. The flags to
avoid are in the third-party commands around them: `npm install` or `npm ci` **without** `--ignore-scripts` (runs
package install scripts), `pip install` **without** `--require-hashes` (accepts unpinned files), and
`curl -k` / `--insecure` (switches TLS verification off; never needed here).
