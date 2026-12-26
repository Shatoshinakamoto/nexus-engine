# Site tools: `build.mjs`, `check.mjs`, `browse.mjs`, `serve.mjs`, `vendor.mjs`, `capture.mjs`

*Added 2026-12-01. Code: `site/tools/`. Feature page: [`features/public-website.md`](../features/public-website.md).
Publication rules: [`files/site-publication-rules.md`](../files/site-publication-rules.md).*

The public NEXUS website is a static site built from this repository by nine Node scripts. None of them needs root,
none listens beyond loopback, and only `vendor.mjs` touches a dependency at run time (the pinned three.js copy).

| Script | Purpose | Network | Writes |
|---|---|---|---|
| `build.mjs` | Builds every page into `site/` | none (a local headless browser renders new Mermaid diagrams) | `site/**.html`, `site/diagrams/`, `site/assets/search-index.json`, `site/sitemap.xml`, `site/.generated.json` |
| `check.mjs` | Checks links, CSP policy, privacy patterns, page structure, headers, the links to the other NEXUS sites, and that every diagram was drawn | none | nothing |
| `check-ecosystem.mjs` | The sister-site link check alone, and with `--live` over HTTPS ([its own page](site-check-ecosystem.md)) | none; with `--live` HTTPS to the other NEXUS sites only | nothing |
| `check-pages.mjs` | The guides, tutorials and examples alone, or one of them ([its own page](site-check-pages.md)) | none | nothing |
| `check-labs.mjs` | The Visual Labs alone, or one of them ([its own page](site-check-labs.md)) | none | with `--write` the two scene files of a lab |
| `browse.mjs` | Opens the pages in a real browser, desktop and phone ([its own page](site-browse.md)) | none; with `--live` HTTPS to one public NEXUS site | with `--shots` pictures in the folder you name |
| `serve.mjs` | Serves `site/` on loopback with the production headers | listens on `127.0.0.1` / `localhost` only | nothing |
| `vendor.mjs` | Copies the pinned three.js build into `site/vendor/three/` with SHA-256 sums | none | `site/vendor/three/` |
| `capture.mjs` | Records real transcripts from a loopback NEXUS runtime / proxy | loopback HTTP to `:11436` and `:11435` only | `site/content/transcripts/*.json` |

Requirements: Node.js 20 or newer. Install the pinned build dependencies once with `cd site/tools && npm ci`
(`npm ci` verifies the lockfile integrity hashes).

## `build.mjs`

```text
node site/tools/build.mjs [--no-diagrams] [--quiet]
```

| Flag | Default | Meaning |
|---|---|---|
| `--no-diagrams` | off | Do not start a browser for new Mermaid diagrams; they are shown as source text |
| `--quiet` | off | Print only warnings and the summary |

Exit codes: `0` built; `1` a page failed (the message names the file and the generator). A `gen` block that cannot
find what it reads (a constant, a route, a transcript, a source file) fails the build, so no page ships a stale
number. Environment: none required.

## `check.mjs`

```text
node site/tools/check.mjs [--links-only] [--json]
```

| Flag | Default | Meaning |
|---|---|---|
| `--links-only` | off | Only check links and anchors |
| `--json` | off | Print findings as JSON |

Exit codes: `0` no problem; `1` at least one problem (printed with its file); `2` the site has not been built.
Findings print the pattern name and a masked sample, never a whole secret (CWE-532).

Since 2026-12-22 `check.mjs` also runs the four offline rules of `check-ecosystem.mjs` (kind `ecosystem`): the pages
this site promises in `site/tools/ecosystem.json` exist, links to another NEXUS site go only to pages that site
promises, no link goes to a repository of the project account outside the public allow-list, and no page or data file
names a private repository ([`files/site-ecosystem.md`](../files/site-ecosystem.md)).

Since 2026-12-22 it also runs the rules of `check-pages.mjs` (kind `pages`), since 2026-12-26 for every
hand-written page: the list of older pages that it left out is empty and removed.

Since 2026-12-22 `check.mjs` also fails on a diagram that could not be drawn (kind `diagram`). When the build cannot
draw a Mermaid block it leaves `site/diagrams/<hash>.failed`, and the page shows the block's source text instead of
a picture. The mark holds the parser's message and the first lines of the block, so a text search finds the
document. Fix the block there and rebuild. Common causes: a `;` inside the text of a sequence-diagram message (use a
comma), and a bracket, slash or `|` inside flowchart text that is not in double quotes (write `A["text (x)"]` and
`-->|"label (x)"|`). The marks are not uploaded to the public site. Tests: `node --test site/tools/check-diagrams.test.mjs`.

The build also keeps the signs `<` and `>` of flowchart labels. Mermaid drops a `>` there and takes `<id>` for a tag, so
"rank >= R" was drawn as "rank = R". Since 2026-12-22 both signs are handed over as text, and a drawing in which one is
missing is refused like a block that cannot be read. You can write the signs as they are.

## `serve.mjs`

```text
node site/tools/serve.mjs [--port 8080] [--host 127.0.0.1]
```

| Flag | Default | Allowed | Meaning |
|---|---|---|---|
| `--port` | `8080` | 1024 to 65535 | TCP port |
| `--host` | `127.0.0.1` | `127.0.0.1`, `localhost` | Listen address; anything else is refused (exit 2) |

Exit codes: `0` stopped with Ctrl-C; `1` port in use; `2` bad argument. Only `GET` and `HEAD` are answered; dot-files
and everything in `site/.vercelignore` are never served; every response carries the headers from `site/vercel.json` plus
`Cache-Control: no-store`. The redirects work too: like Vercel, the server puts the missing slash behind a folder address
before it looks at them. Serving the site from loopback is what lets the "Run against my engine" panels and the
example apps reach a local runtime (the runtime's CORS allow-list accepts only localhost origins).

## `vendor.mjs`

```text
cd site/tools && npm ci && node vendor.mjs
```

No flags. Refuses to copy if the installed three.js version differs from the pinned one; writes the SHA-256 of every
copied file to `site/vendor/three/VERSION`.

## `capture.mjs`

```text
node site/tools/capture.mjs [--only id1,id2] [--model NAME] [--embed-model NAME] [--commit HASH] [--dry-run]
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--only` | comma-separated ids | every plan entry | Record only these entries |
| `--model` | model name | first model of `GET /v1/models` | Chat model used by the plan |
| `--embed-model` | model name | same as `--model` | Model for `/v1/embeddings` |
| `--commit` | 7 to 40 hex characters | commit of the working tree | Commit that the runtime was built from. Give it when the program is older than the tree |
| `--dry-run` | flag | off | List the plan and exit without sending anything |

Exit codes: `0` every requested entry answered 2xx; `1` at least one did not (others are still written, and the earlier
recording of the failed one stays); `2` an unknown option or entry id, no runtime answers on `127.0.0.1:11436`, or the
runtime lists no models. `capture.test.mjs` checks this with a stand-in for the runtime.

The plan is fixed in the script (ids such as `chat-basic`, `chat-stream`, `inject-chat`, `embeddings`,
`sweep-until-answered`). Each transcript records `target`, `method`, `path`, `route`, `model`, `request_body`,
`status`, `ms`, `stream`, `body_text`, `recorded_at`, `commit` and, when the body was shortened for display, a
`note` saying what was cut. The stream with `inject` opens an injectable chat and posts the injection on a timer
(`afterMs`), recording the injection as `<id>-inject`.

Security: fixed loopback bases (CWE-918); no management route and no `Authorization` header, so no secret can be
recorded (CWE-200); local absolute paths replaced by `<models>/file` or `<local path>` before saving; ids matched
against `^[a-z0-9][a-z0-9-]{0,63}$` before they become file names (CWE-22); every request has a timeout (CWE-400).

## Examples

```sh
# Basic: rebuild and check
node site/tools/build.mjs && node site/tools/check.mjs

# Common: record fresh transcripts from a running runtime, rebuild, preview locally
nexus-runtime serve --models-dir ~/models/qwen2.5-0.5b-instruct-gguf &
node site/tools/capture.mjs --model qwen2.5-0.5b-instruct-q4_k_m
node site/tools/build.mjs && node site/tools/check.mjs
node site/tools/serve.mjs --port 8080

# Advanced: re-record only the injection transcript with another model
node site/tools/capture.mjs --only inject-chat --model qwen2.5-0.5b-instruct-q8_0
```
