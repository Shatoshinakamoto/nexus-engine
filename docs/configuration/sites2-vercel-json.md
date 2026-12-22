# `sites2/vercel.json`: host settings for the sites2 prototype

*Added 2026-12-22. Feature page: [`features/sites2-prototype.md`](../features/sites2-prototype.md). Upload
exclusions (`sites2/.vercelignore`): [`files/sites2-link-allowlist.md`](../files/sites2-link-allowlist.md).*

JSON cannot hold comments, so every key is documented here.

## Location, format, precedence, reloading

- **Location:** `sites2/vercel.json`. It applies only to a Vercel deployment whose root directory is `sites2/`.
  The live site has its own file, `site/vercel.json`, which this one does not affect.
- **Format:** JSON, schema `https://openapi.vercel.sh/vercel.json`.
- **Precedence:** header rules are applied in order and a later rule adds to (or, for the same header name,
  replaces) an earlier one. Project settings in the Vercel dashboard cannot weaken headers set here.
- **Reloading:** the file is read when a deployment is created. A change takes effect with the next deployment,
  never on a running one. Locally, restart `node sites2/tools/serve.mjs`, which reads the same file.
- **Secrets:** none. Nothing in this file is confidential and nothing here should ever come from a secrets
  manager or an environment variable. There are no environment variables for this site.
- **Deployments:** there is no automatic deployment and no build step. Do not deploy to production without the
  owner's approval.

## Top-level keys

| Key | Type | Value here | Vercel default | Allowed | Required | Description | Security impact |
|---|---|---|---|---|---|---|---|
| `$schema` | string | `https://openapi.vercel.sh/vercel.json` | none | that URL | no | Lets editors validate the file | None at run time (it is not fetched by the site) |
| `cleanUrls` | boolean | `false` | `false` | `true`, `false` | no | Keep `.html` in file URLs | Keeps one URL per page, so the link checker's view matches the host's |
| `trailingSlash` | boolean | `true` | unset | `true`, `false` | no | `/models` redirects to `/models/` | Relative links inside a folder page resolve as the checker expects; avoids a path-confusion class of broken or misdirected links |
| `headers` | array | two rules, below | none | list of `{source, headers[]}` | yes for this site | Response headers by path pattern | This is where the content security policy and the other protections are set; `check.mjs` fails if any is missing or weakened |

Keys that must **not** be added (`check.mjs` refuses them): `rewrites`, `redirects`, `functions`, `buildCommand`.
The site is static files only; a rewrite or redirect could send visitors elsewhere (CWE-601) and a function would
add server code that nothing here reviews.

## Rule 1: every path (`"source": "/(.*)"`)

| Header | Value | Recommended secure value | What it does | Reference |
|---|---|---|---|---|
| `X-Content-Type-Options` | `nosniff` | `nosniff` | The browser must not guess a file's type | CWE-430, OWASP Secure Headers, NIST SI-10 |
| `X-Frame-Options` | `DENY` | `DENY` | Older browsers: the pages cannot be framed | CWE-1021 |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | this, or stricter | Other sites learn only the origin, never the page path | CWE-200 |
| `Cross-Origin-Opener-Policy` | `same-origin` | `same-origin` | A window opened from another origin gets no handle on these pages | CWE-1022 |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` | every unused feature `()` | The pages, and anything in them, cannot ask for these device features | NIST CM-7 (least functionality) |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` | one year or more | Browsers use HTTPS only for two years | CWE-319, NIST SC-8 |
| `X-Robots-Tag` | `noindex, nofollow` | keep while this is a prototype | Search engines must not index the prototype as if it were the public site | NIST CM-3 |
| `Content-Security-Policy` | see below | see below | Which sources the pages may load from | CWE-79, OWASP ASVS V14.4, NIST SC-18 |

The policy, directive by directive:

| Directive | Value | Why |
|---|---|---|
| `default-src` | `'self'` | Anything not named below may come from this site only |
| `img-src` | `'self'` | Pictures are files in `assets/media/`; no `data:` and no other host |
| `media-src` | `'self'` | Sound clips are files in `assets/media/` |
| `font-src` | `'self'` | Fonts are vendored in `assets/fonts/`; no font service sees a visitor |
| `style-src` | `'self'` | One style sheet; no inline style, so no `'unsafe-inline'` |
| `script-src` | `'self'` | Two script files; no inline script and no `eval`, so no `'unsafe-inline'` or `'unsafe-eval'` |
| `connect-src` | `'none'` | The pages make no request from script at all |
| `object-src` | `'none'` | No plug-in content |
| `frame-src` | `'none'` | The pages embed no frame |
| `frame-ancestors` | `'none'` | No site may frame these pages |
| `base-uri` | `'self'` | An injected `<base>` cannot redirect relative links |
| `form-action` | `'none'` | There are no forms; none can be added that posts anywhere |

Do not add `'unsafe-inline'`, `'unsafe-eval'`, `'unsafe-hashes'`, `*`, `data:`, `blob:` or an `http:`/`https:`
source: `check.mjs` refuses each of them. If a future page needs something the policy forbids, change the page.

## Rule 2: assets (`"source": "/assets/(.*)"`)

| Header | Value | What it does | Security impact |
|---|---|---|---|
| `Cache-Control` | `public, max-age=3600, must-revalidate` | Browsers keep fonts, pictures, style and scripts for an hour, then ask again | A short lifetime means a corrected file reaches visitors within the hour. HTML pages get the host default (revalidated each time) |

## Complete annotated example

This is the file as committed. It has no placeholder values because it holds no secret and no host name.

```json
{
  "$schema": "https://openapi.vercel.sh/vercel.json",
  "cleanUrls": false,
  "trailingSlash": true,
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "X-Frame-Options", "value": "DENY" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
        { "key": "Cross-Origin-Opener-Policy", "value": "same-origin" },
        { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=(), payment=(), usb=()" },
        { "key": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains" },
        { "key": "X-Robots-Tag", "value": "noindex, nofollow" },
        { "key": "Content-Security-Policy", "value": "default-src 'self'; img-src 'self'; media-src 'self'; font-src 'self'; style-src 'self'; script-src 'self'; connect-src 'none'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'" }
      ]
    },
    {
      "source": "/assets/(.*)",
      "headers": [
        { "key": "Cache-Control", "value": "public, max-age=3600, must-revalidate" }
      ]
    }
  ]
}
```

## Differences from `site/vercel.json`

- `X-Robots-Tag: noindex, nofollow` is added (prototype).
- `connect-src 'none'` instead of the live site's loopback allowance: the prototype has no "run against my
  engine" panels, so it never calls anything.
- `media-src 'self'` is named, because the models page plays sound clips.
- `img-src 'self'` without `data:`, and `frame-src 'none'` instead of `'self'`: the prototype has no inline
  pictures and embeds no frame, so both are tighter than the live site needs to be.
- `interest-cohort=()` is left out of `Permissions-Policy`: current Chromium does not know the feature and logs a
  warning for it.

## Changing it safely

1. Edit `sites2/vercel.json`.
2. Run `node sites2/tools/check.mjs` (required headers and directives) and `node sites2/tools/test-check.mjs`.
3. Run `node sites2/tools/test-browser.cjs`: it reads the headers as served and fails on any policy violation.
4. Update the tables on this page and add a `docs/SECURITY-LOG.md` entry for any header or policy change.
5. A change that loosens a header needs the owner's approval.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| The console says "Refused to load ... because it violates the Content Security Policy" | A page tried to load something the policy forbids | Remove the inline code or outside source from the page; do not loosen the policy |
| `/models` shows a redirect | `trailingSlash: true` | Link to `/models/` |
| A change to the file has no effect | Deployments read it once | Make a new (preview) deployment, or restart `serve.mjs` locally |
| `check.mjs`: `the content security policy must contain: ...` | A directive was edited or removed | Restore the directive exactly as in the table |
