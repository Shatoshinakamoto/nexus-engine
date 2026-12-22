# `site/tools/check-pages.mjs`: check the guides, tutorials and examples of the public site

*Added 2026-12-22. Code: `site/tools/check-pages.mjs`, `site/tools/lib/page-checks.mjs`, `site/tools/lib/rustflags.mjs`.
Feature page: [features/public-website.md](../features/public-website.md). The other site tools:
[site-tools.md](site-tools.md).*

## Purpose

Older pages of the site named commands, options, routes and settings that the programs do not have. This command
compares the hand-written pages in `site/content/{learn,tutorials,examples}` with the source code and refuses such a
page. `node site/tools/check.mjs` runs the same rules for the whole site before a merge; use this command while you
write one page. Visual Labs have [their own checker](site-check-labs.md).

Required privileges: none. It reads the repository, writes nothing, starts no program and opens no network connection.
It needs the packages of the site builder once (`cd site/tools && npm ci --ignore-scripts`).

## Synopsis

```text
node site/tools/check-pages.mjs [--only <section>/<id>] [--json]
```

| Option | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `--only` | `learn/<id>`, `tutorials/<id>` or `examples/<id>`; lower-case letters, digits and dashes | all pages | Checks one page. A page that does not exist is a problem | The value must match a fixed pattern, so it can never name a file outside the folder (CWE-22) |
| `--json` | none | off | Prints `{"checked": [...], "problems": [{"file", "msg"}]}` | A message quotes only the word that was refused |

There are no short forms and no dangerous options. Environment variables read: none.

| Exit code | Meaning |
|---|---|
| 0 | No problems |
| 1 | At least one problem |
| 2 | Wrong usage |

## What it refuses

| Rule | How it is compared |
|---|---|
| A `nexus-...` program or an option it does not have | Programs come from the `Cargo.toml` files; options from the clap fields, the matched words and the usage texts of the crate |
| A route that no server answers, for example `GET /ready` | The routers of the runtime and the proxy, and the texts of the MCP gateway and the desktop core |
| A `NEXUS_...` variable that nothing reads | The same scan that fills the reference page of the variables |
| An npm script, a script file or a crate that does not exist | The `package.json` files and the file system |
| A generator block that fails, or a live panel without a real route or recording | The real generators run |
| A link to a missing page, document or source file | The file system |
| A guide without a status, a status note, the boxes `:::plain` and `:::honest`, or a link to its source file | A reader must see what is on, what was tried and where the code is |
| Wording that promises too much, claims of certification, long dashes, bare plan row ids | Fixed word lists |
| The name of a private repository, an address that is not loopback or an example, a value that looks like a key | CWE-200, CWE-798 |
| More words than a page may have (1,800; the five long reference pages have their own limit) | Split the page |

It cannot tell whether a sentence is true. It finds names that do not exist; a person or a second reader still has to
compare the text with the code.

## The list of old pages

`PENDING` in `lib/page-checks.mjs` names the pages that were written before these rules. `check.mjs` leaves them out;
`check-pages.mjs` reports them. Take a page off the list when you rewrite it. A new page never goes on the list, and a
test fails when a page outside the list has a problem or when the list names a page that does not exist.

## Examples

```sh
# Basic: all pages, the old ones included
node site/tools/check-pages.mjs

# Common: the page you are writing
node site/tools/check-pages.mjs --only learn/tool-calls

# Advanced: how many problems each page has, for a script
node site/tools/check-pages.mjs --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const n={};for(const p of JSON.parse(s).problems)n[p.file]=(n[p.file]||0)+1;console.log(n)})'

# The tests of the rules
node --test site/tools/page-checks.test.mjs
```

## Security

- **CWE-22:** the page name is matched against a fixed pattern; links and `ref` lines with `..` that leave the site
  are refused before anything is looked up.
- **CWE-1333, CWE-400:** the patterns have no nested repeats, routes are escaped before they become a pattern, and a
  page may have at most 128 KiB. A test checks a long hostile page.
- **CWE-200, CWE-798:** private names, real addresses and values that look like keys stop the check.
- **NIST SP 800-53 SA-11, NIST SSDF PW.7:** claims on a page are compared with the code each time the site is checked.

## Dependencies

None of its own. It uses the site's generators, so the pinned packages in `site/tools/package-lock.json` must be
installed ([site-tools.md](site-tools.md)).
