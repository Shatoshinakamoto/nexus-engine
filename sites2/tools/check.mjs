#!/usr/bin/env node
/**
 * File: sites2/tools/check.mjs
 * Purpose: static checks of the sites2 prototype, run before every commit and deployment.
 *          It reads the generated pages and the assets exactly as they would be served and
 *          fails if anything breaks the site's own rules: a dead link, a link to a host
 *          that is not on the allow-list, inline script or style (which the content
 *          security policy would block), a picture without a text alternative, a colour
 *          pair that is too faint to read, a media file that does not match its
 *          provenance record, a count on the pages that the repository does not back,
 *          words about a release other than the one the pages link to, a sister project's
 *          site that is missing or named differently, or a weakened security header.
 *
 * Usage:   node sites2/tools/check.mjs
 * Exit codes: 0 every check passed; 1 at least one check failed (each failure is printed);
 *             2 unknown argument.
 *
 * Inputs (read only, all inside this repository):
 *   - sites2/.generated.json, the pages it lists, sites2/assets/**, sites2/vercel.json,
 *     sites2/.vercelignore
 *   - sites2/src/facts.mjs (the fixed lower bounds for the counts the pages quote), and
 *     HistoryTest/runs/ and docs/features/ (names only, counted to confirm those bounds)
 *   - site/   (to confirm that a link to the published docs site points at a page that exists)
 *   - site/tools/ecosystem.json (the list of NEXUS sites that all four sites share)
 *   - the repository tree (to confirm that a GitHub link points at a path that exists)
 * Outputs: a report on standard output; nothing is written.
 *
 * Trust boundary: the pages are produced by sites2/tools/build.mjs from trusted templates and
 *          from data files that are untrusted for HTML purposes. This tool is the independent
 *          second look at that output, so it parses the HTML itself and does not reuse the
 *          builder's helpers.
 *
 * Security controls checked here:
 *   - CWE-79 / OWASP ASVS V14.4 (CSP): no inline <script>, no <style>, no style attribute,
 *     no event-handler attribute and no javascript: URL, so `script-src 'self'; style-src
 *     'self'` holds without exceptions.
 *   - CWE-829 (untrusted functionality): scripts, styles, fonts, pictures and sound must be
 *     same-origin files that exist; the style sheet has no @import and no remote url().
 *   - CWE-601 / CWE-1022: outbound links must start with an allow-listed prefix, use https and
 *     carry rel="noopener noreferrer". The allow-list is written out in this file and nowhere
 *     read from data: the shared list of sister sites says which links a page must have, never
 *     which links it may have.
 *   - CWE-345 / NIST SI-7: every page matches its SHA-256 in .generated.json and every media
 *     file matches its SHA-256 in the provenance manifest.
 *   - CWE-345 (claims): the pages quote two counts as fixed lower bounds ("2,800+ test
 *     runs"). The real run folders and feature pages are counted here, and a bound above
 *     the real count fails, so the site can understate but never overstate. Every
 *     "<number>+" label in the text of a published page must be one of those two bounds,
 *     beside the thing it counts, so a page cannot quote a count that is not checked.
 *   - CWE-345 (advice about the download): the pages warn about the alpha they link to (a
 *     known privacy fault, the Linux it needs). All release links must name one release and
 *     every "alpha <number>" in the text must be that release, so a new release cannot be
 *     linked while the pages still describe the old one. A link to the release must be
 *     described by the note that names those facts and must come after it, so no download
 *     button skips them, on the smallest phone either.
 *   - CWE-200 / CWE-532: no e-mail address, private network address or home-folder path in
 *     anything that is published.
 *   - CWE-693 / CWE-1021: the security headers in vercel.json are present and the policy has
 *     no 'unsafe-inline', no 'unsafe-eval' and no wildcard source.
 *   - NIST CM-3 (change control): vercel.json keeps automatic deployments from Git pushes off,
 *     so the prototype is only ever deployed on purpose.
 *   - CWE-22: every path taken from a page is resolved and must stay inside its base folder.
 *   - WCAG 2.2 AA 1.4.3: each text colour token reaches 4.5:1 on each background token in
 *     both themes; 1.1.1: every picture has a text alternative; 1.3.1 / 2.4.6: one h1 and no
 *     skipped heading level; 4.1.2: ARIA references point at elements that exist.
 *
 * Dependencies: Node.js 22 standard library, and site/tools/ecosystem.mjs of this repository
 *          (the validating loader of the shared list; standard library only). No network access
 *          and no child process.
 */

import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, posix, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import { FLOORS } from '../src/facts.mjs';
import { loadEcosystem } from '../../site/tools/ecosystem.mjs';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REPO = resolve(SITE, '..');

// SECURITY: this tool takes no arguments (CWE-20); nothing from the command line reaches a path.
if (process.argv.length > 2) { console.error('check.mjs: this tool takes no options'); process.exit(2); }

/**
 * Outbound link allow-list (CWE-601). A link must START with one of these prefixes.
 * Keep it in step with LINKS in sites2/src/layout.mjs and with the sister sites in
 * site/tools/ecosystem.json; docs/files/sites2-link-allowlist.md records why each entry is here.
 */
const ALLOWED_PREFIXES = [
  'https://nexus-engine-docs-sigma.vercel.app/',
  'https://github.com/Shatoshinakamoto/nexus-engine',
  'https://nexus-database-docs.vercel.app/',
  'https://p2p-ai-docs.vercel.app/',
  'https://nexus-p2p-ide-docs.vercel.app/',
];
const DOCS_SITE = 'https://nexus-engine-docs-sigma.vercel.app/';
const REPO_URL = 'https://github.com/Shatoshinakamoto/nexus-engine';

/** Headers every response must carry (sites2/vercel.json, source "/(.*)"). */
const REQUIRED_HEADERS = ['X-Content-Type-Options', 'X-Frame-Options', 'Referrer-Policy', 'Cross-Origin-Opener-Policy', 'Permissions-Policy', 'Strict-Transport-Security', 'X-Robots-Tag', 'Content-Security-Policy'];
/** Directives the content security policy must contain, word for word. */
const REQUIRED_CSP = ["default-src 'self'", "img-src 'self'", "media-src 'self'", "font-src 'self'", "style-src 'self'", "script-src 'self'", "connect-src 'none'", "object-src 'none'", "frame-src 'none'", "frame-ancestors 'none'", "base-uri 'self'", "form-action 'none'"];

/** Elements that never have an end tag. */
const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);

const failures = [];
let checks = 0;
/**
 * Record one check.
 * @param {boolean} ok whether the check passed
 * @param {string} where file the check is about
 * @param {string} message what is wrong when it failed
 */
function expect(ok, where, message) {
  checks += 1;
  if (!ok) failures.push(`${where}: ${message}`);
}

/**
 * Resolve a path below a base folder and refuse anything that leaves it.
 * @param {string} base absolute folder
 * @param {string} rel path relative to base (POSIX separators)
 * @returns {string|null} the absolute path, or null when it would leave the base
 * Security: path traversal guard (CWE-22) for every path read from a page or a manifest.
 */
function inside(base, rel) {
  const full = resolve(base, ...rel.split('/'));
  return full === base || full.startsWith(base + sep) ? full : null;
}

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

/**
 * A small HTML tokenizer: it returns every start tag with its attributes, and the text of
 * <script> and <style> elements. It is quote-aware, so a ">" inside an attribute value does
 * not end the tag.
 * @param {string} html the document
 * @returns {{tags: {name: string, attrs: Map<string, string>, close: boolean}[], comments: string[], scripts: string[], styles: number, text: string}}
 * Security: this is a checker, not a sanitizer; it only has to read the builder's own
 *           well-formed output, and it fails closed (throws) on a tag it cannot finish.
 */
function scan(html) {
  const tags = []; const comments = []; const scripts = []; let styles = 0; let text = '';
  let i = 0;
  while (i < html.length) {
    const lt = html.indexOf('<', i);
    if (lt === -1) { text += html.slice(i); break; }
    text += html.slice(i, lt);
    if (html.startsWith('<!--', lt)) {
      const end = html.indexOf('-->', lt + 4);
      if (end === -1) throw new Error('comment is not closed');
      comments.push(html.slice(lt + 4, end)); i = end + 3; continue;
    }
    if (html[lt + 1] === '!') { i = html.indexOf('>', lt) + 1; if (i === 0) throw new Error('declaration is not closed'); continue; }
    const close = html[lt + 1] === '/';
    const m = /^[a-zA-Z][a-zA-Z0-9-]*/.exec(html.slice(lt + (close ? 2 : 1), lt + 64));
    if (!m) { text += '<'; i = lt + 1; continue; }
    const name = m[0].toLowerCase();
    let p = lt + (close ? 2 : 1) + m[0].length;
    const attrs = new Map();
    for (;;) {
      while (p < html.length && /[\s/]/.test(html[p])) p += 1;
      if (p >= html.length) throw new Error(`<${name}> is not closed`);
      if (html[p] === '>') { p += 1; break; }
      let q = p;
      while (q < html.length && !/[\s=>/]/.test(html[q])) q += 1;
      const key = html.slice(p, q).toLowerCase();
      p = q;
      while (p < html.length && /\s/.test(html[p])) p += 1;
      let value = '';
      if (html[p] === '=') {
        p += 1;
        while (p < html.length && /\s/.test(html[p])) p += 1;
        const quote = html[p];
        if (quote === '"' || quote === "'") {
          const end = html.indexOf(quote, p + 1);
          if (end === -1) throw new Error(`attribute ${key} of <${name}> is not closed`);
          value = html.slice(p + 1, end); p = end + 1;
        } else {
          q = p;
          while (q < html.length && !/[\s>]/.test(html[q])) q += 1;
          value = html.slice(p, q); p = q;
        }
      }
      if (key) attrs.set(key, value);
    }
    tags.push({ name, attrs, close });
    i = p;
    // The content of <script> and <style> is raw text: take it whole.
    if (!close && (name === 'script' || name === 'style')) {
      const end = html.toLowerCase().indexOf(`</${name}`, i);
      if (end === -1) throw new Error(`<${name}> is not closed`);
      if (name === 'script') scripts.push(html.slice(i, end)); else styles += 1;
      i = end;
    }
  }
  return { tags, comments, scripts, styles, text };
}

/** Decode the few character references the builder writes, so URLs compare correctly. */
const unescape = (s) => s.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>');

/**
 * Find things that must never be published (CWE-200, CWE-532).
 * @param {string} where file name for the report
 * @param {string} text file content
 */
function scrub(where, text) {
  expect(!/[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}/.test(text.replace(/@font-face|@media|@supports|@keyframes|@fontsource[-\w/]*/g, '')), where, 'contains something that looks like an e-mail address');
  // 127.0.0.1 is the product's own loopback address and is meant to be shown.
  expect(!/\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/.test(text), where, 'contains a private network address');
  expect(!/(\/home\/[a-z0-9_-]+\/|\/Users\/[A-Za-z0-9_-]+\/|[A-Za-z]:\\Users\\)/.test(text), where, 'contains a home-folder path');
  expect(!/javascript:/i.test(text), where, 'contains the text "javascript:"');
}

// ---------------------------------------------------------------- pages
const generatedPath = join(SITE, '.generated.json');
if (!existsSync(generatedPath)) { console.error('check.mjs: sites2/.generated.json is missing. Run: node sites2/tools/build.mjs'); process.exit(1); }
const generated = JSON.parse(readFileSync(generatedPath, 'utf8'));
const pages = new Map();
for (const entry of generated.files) {
  const file = inside(SITE, entry.file);
  expect(file !== null && existsSync(file), entry.file, 'listed in .generated.json but missing');
  if (!file || !existsSync(file)) continue;
  const buf = readFileSync(file);
  // SECURITY: a page that was edited by hand no longer matches the record (CWE-345, NIST SI-7).
  expect(sha256(buf) === entry.sha256, entry.file, 'does not match its SHA-256 in .generated.json (edited by hand, or the build is stale)');
  expect(buf.length < 300 * 1024, entry.file, `is ${buf.length} bytes; the budget for one page is 300 KiB`);
  const html = buf.toString('utf8');
  pages.set(entry.file, { html, doc: scan(html) });
}

/** Ids defined by each page, for fragment links. */
const idsOf = new Map();
for (const [file, { doc }] of pages) {
  const ids = new Set();
  for (const t of doc.tags) {
    if (t.close || !t.attrs.has('id')) continue;
    const id = t.attrs.get('id');
    expect(!ids.has(id), file, `id "${id}" is used twice`);
    ids.add(id);
  }
  idsOf.set(file, ids);
}

/**
 * Check one link or asset reference.
 * @param {string} file page that holds the reference (path relative to sites2/)
 * @param {{name: string, attrs: Map<string, string>}} tag the element
 * @param {string} raw the attribute value
 * @param {boolean} isAsset true for src/srcset/poster and for <link href>
 */
function checkRef(file, tag, raw, isAsset) {
  const url = unescape(raw).trim();
  if (url === '') { expect(false, file, `<${tag.name}> has an empty link`); return; }
  if (/^[a-z][a-z0-9+.-]*:/i.test(url) || url.startsWith('//')) {
    // SECURITY: assets must be same-origin (CWE-829); pages may only link out to the allow-list (CWE-601).
    expect(!isAsset, file, `<${tag.name}> loads from another origin: ${url}`);
    expect(ALLOWED_PREFIXES.some((p) => url.startsWith(p)), file, `link to a place that is not on the allow-list: ${url}`);
    if (tag.name === 'a') {
      const rel = (tag.attrs.get('rel') || '').split(/\s+/);
      expect(rel.includes('noopener') && rel.includes('noreferrer'), file, `outbound link without rel="noopener noreferrer": ${url}`);
    }
    if (url.startsWith(DOCS_SITE)) {
      // A link to the published docs site must point at a page the docs builder really wrote.
      let path = url.slice(DOCS_SITE.length).split('#')[0].split('?')[0];
      if (path === '' || path.endsWith('/')) path += 'index.html';
      const target = inside(join(REPO, 'site'), path);
      expect(target !== null && existsSync(target), file, `docs-site link has no page behind it: ${url}`);
    } else if (url.startsWith(`${REPO_URL}/blob/main/`) || url.startsWith(`${REPO_URL}/tree/main/`)) {
      const path = decodeURIComponent(url.slice(REPO_URL.length + '/blob/main/'.length).split('#')[0].split('?')[0]);
      const target = inside(REPO, path);
      expect(target !== null && existsSync(target), file, `GitHub link points at a path that is not in the repository: ${url}`);
    }
    return;
  }
  const [pathPart, fragment] = url.split('#');
  let targetFile = file;
  if (pathPart !== '') {
    // Root-relative links (the 404 page) start at the site root; others at the page's folder.
    let rel = pathPart.startsWith('/') ? pathPart.slice(1) : posix.join(posix.dirname(file), pathPart);
    rel = posix.normalize(rel);
    if (rel === '.' || rel === './') rel = '';
    if (rel === '' || rel.endsWith('/')) rel += 'index.html';
    const target = inside(SITE, rel);
    const ok = target !== null && existsSync(target) && statSync(target).isFile();
    expect(ok, file, `broken link or missing file: ${url}`);
    if (!ok) return;
    // SECURITY: nothing the host leaves out (.vercelignore) may be linked from a page.
    expect(!/^(tools|src)\//.test(rel) && rel !== 'README.md' && !rel.startsWith('.'), file, `links to a file that is not published: ${url}`);
    targetFile = rel;
  }
  if (fragment !== undefined && fragment !== '' && idsOf.has(targetFile)) {
    expect(idsOf.get(targetFile).has(fragment), file, `link to #${fragment}, which does not exist in ${targetFile}`);
  }
}

for (const [file, { html, doc }] of pages) {
  scrub(file, html);
  // ---- content security policy: nothing inline (CWE-79, ASVS V14.4)
  expect(doc.styles === 0, file, 'has a <style> element (style-src is same-origin files only)');
  expect(doc.scripts.every((s) => s.trim() === ''), file, 'has an inline <script> (script-src is same-origin files only)');
  expect(doc.comments.length === 0, file, 'has an HTML comment (comments are not published)');
  let h1 = 0; let lastLevel = 0; let title = false; let description = false; let lang = false; let viewport = false;
  for (const tag of doc.tags) {
    if (tag.close) continue;
    for (const [key, value] of tag.attrs) {
      expect(key !== 'style', file, `<${tag.name}> has a style attribute`);
      expect(!/^on[a-z]/.test(key), file, `<${tag.name}> has an event-handler attribute (${key})`);
      if (key === 'href' || key === 'src' || key === 'poster') checkRef(file, tag, value, key !== 'href' || tag.name === 'link');
      if (key === 'srcset') for (const part of value.split(',')) checkRef(file, tag, part.trim().split(/\s+/)[0], true);
      if (key === 'aria-labelledby' || key === 'aria-controls' || key === 'aria-describedby' || key === 'for') {
        for (const id of value.split(/\s+/).filter(Boolean)) expect(idsOf.get(file).has(id), file, `${key}="${id}" points at an id that does not exist`);
      }
    }
    if (tag.name === 'script') {
      expect(tag.attrs.has('src'), file, '<script> without src');
      expect(!tag.attrs.has('integrity') || tag.attrs.get('integrity') !== '', file, '<script> has an empty integrity attribute');
    }
    if (tag.name === 'html') lang = (tag.attrs.get('lang') || '') !== '';
    if (tag.name === 'title') title = true;
    if (tag.name === 'meta' && tag.attrs.get('name') === 'description') description = (tag.attrs.get('content') || '').length > 20;
    if (tag.name === 'meta' && tag.attrs.get('name') === 'viewport') viewport = !/user-scalable\s*=\s*no|maximum-scale\s*=\s*1(\D|$)/.test(tag.attrs.get('content') || '');
    if (tag.name === 'meta') expect((tag.attrs.get('http-equiv') || '').toLowerCase() !== 'refresh', file, 'has a meta refresh');
    if (tag.name === 'base') expect(false, file, 'has a <base> element');
    if (tag.name === 'iframe' || tag.name === 'object' || tag.name === 'embed' || tag.name === 'form') expect(false, file, `has a <${tag.name}> element, which the policy forbids`);
    if (tag.name === 'img') {
      // WCAG 1.1.1: a text alternative (an empty alt is allowed for a purely decorative picture).
      expect(tag.attrs.has('alt'), file, `<img src="${tag.attrs.get('src')}"> has no alt attribute`);
      // Width and height reserve the space, so the page does not jump while pictures load.
      expect(/^\d+$/.test(tag.attrs.get('width') || '') && /^\d+$/.test(tag.attrs.get('height') || ''), file, `<img src="${tag.attrs.get('src')}"> has no width and height`);
    }
    if (tag.name === 'a') expect(tag.attrs.has('href'), file, '<a> without href');
    if (tag.name === 'a' && tag.attrs.get('target') === '_blank') {
      const rel = (tag.attrs.get('rel') || '').split(/\s+/);
      // SECURITY: a new tab must not get a handle on this page (CWE-1022).
      expect(rel.includes('noopener'), file, 'target="_blank" without rel="noopener"');
    }
    if (tag.name === 'button') expect(tag.attrs.get('type') === 'button', file, '<button> without type="button"');
    if (tag.name === 'audio' || tag.name === 'video') expect(tag.attrs.has('controls') && !tag.attrs.has('autoplay'), file, `<${tag.name}> must have controls and must not autoplay`);
    const level = /^h([1-6])$/.exec(tag.name);
    if (level) {
      const n = Number(level[1]);
      if (n === 1) h1 += 1;
      // WCAG 1.3.1: headings go down one level at a time.
      expect(lastLevel === 0 || n <= lastLevel + 1, file, `heading level jumps from h${lastLevel} to h${n}`);
      lastLevel = n;
    }
  }
  expect(h1 === 1, file, `has ${h1} h1 elements; there must be exactly one`);
  expect(title && description && lang && viewport, file, 'needs a title, a description, a lang attribute and a viewport that allows zoom');
  // Start and end tags must balance (a stray tag would change the outline the checks above read).
  const stack = [];
  let balanced = true;
  for (const tag of doc.tags) {
    if (VOID.has(tag.name) || ['path', 'circle', 'line', 'rect', 'ellipse', 'polyline', 'polygon', 'stop', 'use'].includes(tag.name)) continue;
    if (!tag.close) stack.push(tag.name);
    else if (stack.pop() !== tag.name) { balanced = false; break; }
  }
  expect(balanced && stack.length === 0, file, 'start and end tags do not balance');
}

// ---------------------------------------------------------------- style sheet and scripts
const assetsDir = join(SITE, 'assets');
const cssFiles = readdirSync(assetsDir).filter((n) => n.endsWith('.css'));
const jsFiles = readdirSync(assetsDir).filter((n) => n.endsWith('.js'));
expect(cssFiles.length > 0 && jsFiles.length > 0, 'assets/', 'style sheet or scripts are missing');
let css = '';
for (const name of cssFiles) {
  const where = `assets/${name}`;
  const raw = readFileSync(join(assetsDir, name), 'utf8');
  scrub(where, raw);
  // Comments are prose (they may name the things this check forbids), so the rules are read without them.
  const text = raw.replace(/\/\*[\s\S]*?\*\//g, '');
  css += text;
  // SECURITY: no style from another origin (CWE-829); the policy would block it anyway.
  expect(!/@import/i.test(text), where, 'has an @import');
  expect(!/expression\s*\(|(^|[^a-z-])behavior\s*:/i.test(text), where, 'uses a legacy script-in-CSS feature');
  for (const m of text.matchAll(/url\(\s*(['"]?)([^'")]+)\1\s*\)/g)) {
    const url = m[2];
    expect(!/^([a-z][a-z0-9+.-]*:|\/\/)/i.test(url), where, `url() points outside the site: ${url}`);
    const target = inside(assetsDir, url.split('#')[0].split('?')[0]);
    expect(target !== null && existsSync(target), where, `url() points at a missing file: ${url}`);
  }
}
for (const name of jsFiles) {
  const where = `assets/${name}`;
  const text = readFileSync(join(assetsDir, name), 'utf8');
  scrub(where, text);
  // SECURITY: the site's scripts only show and hide things. They must not build HTML from
  // strings, evaluate text as code or talk to a network (CWE-79, CWE-95, CWE-918).
  for (const [pattern, what] of [
    [/\beval\s*\(/, 'eval()'], [/\bnew\s+Function\b/, 'new Function'], [/\.innerHTML\b/, 'innerHTML'], [/\.outerHTML\b/, 'outerHTML'],
    [/insertAdjacentHTML/, 'insertAdjacentHTML'], [/document\.write/, 'document.write'], [/\bfetch\s*\(/, 'fetch()'],
    [/XMLHttpRequest/, 'XMLHttpRequest'], [/\bWebSocket\b/, 'WebSocket'], [/\bEventSource\b/, 'EventSource'], [/sendBeacon/, 'sendBeacon'],
    [/\bimport\s*\(/, 'dynamic import'], [/document\.cookie/, 'document.cookie'], [/setTimeout\s*\(\s*['"`]/, 'setTimeout with a string'],
  ]) expect(!pattern.test(text), where, `uses ${what}`);
}

// ---------------------------------------------------------------- colour contrast (WCAG 2.2 AA, 1.4.3)
/**
 * Read the colour tokens of one rule block.
 * @param {string} start the text the block starts with
 * @returns {Map<string, string>|null} token name to #rrggbb
 */
function tokens(start) {
  const from = css.indexOf(start);
  if (from === -1) return null;
  const to = css.indexOf('}', from);
  return new Map([...css.slice(from, to).matchAll(/(--[a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b/g)].map((m) => [m[1], m[2]]));
}
/** Relative luminance of #rrggbb (WCAG definition). */
function luminance(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
/** Contrast ratio of two #rrggbb colours. */
function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}
const TEXT_TOKENS = ['--text', '--text-2', '--muted', '--link', '--ok', '--info', '--warn', '--exp', '--plan', '--slow', '--neg'];
const BACKGROUND_TOKENS = ['--bg', '--bg-2', '--surface', '--surface-2'];
const themes = { dark: tokens(':root {'), light: tokens('html[data-theme="light"] {'), 'light (system setting)': tokens('html:not([data-theme]) {') };
let worst = { ratio: Infinity, pair: '' };
for (const [theme, t] of Object.entries(themes)) {
  expect(t !== null, 'assets/site.css', `the ${theme} token block was not found`);
  if (!t) continue;
  for (const fg of TEXT_TOKENS) {
    for (const bg of BACKGROUND_TOKENS) {
      const ok = t.has(fg) && t.has(bg);
      const ratio = ok ? contrast(t.get(fg), t.get(bg)) : 0;
      if (ok && ratio < worst.ratio) worst = { ratio, pair: `${fg} on ${bg}, ${theme}` };
      expect(ratio >= 4.5, 'assets/site.css', `${theme}: ${fg} on ${bg} is ${ratio.toFixed(2)}:1; text needs 4.5:1`);
    }
  }
  if (t.has('--btn-text') && t.has('--btn-bg')) expect(contrast(t.get('--btn-text'), t.get('--btn-bg')) >= 4.5, 'assets/site.css', `${theme}: button text is too faint`);
  // The brand sweep is only used for large display type and drawings, which need 3:1.
  for (const c of ['--c1', '--c2', '--c3', '--c4']) expect(t.has(c) && contrast(t.get(c), t.get('--bg')) >= 3, 'assets/site.css', `${theme}: ${c} on --bg is under 3:1`);
}
// The light theme is written twice (chosen with the switch, or by the system setting): both must agree.
if (themes.light && themes['light (system setting)']) {
  const a = JSON.stringify([...themes.light].sort()); const b = JSON.stringify([...themes['light (system setting)']].sort());
  expect(a === b, 'assets/site.css', 'the two light theme blocks differ');
}

// ---------------------------------------------------------------- media provenance (CWE-345, NIST SI-7)
const mediaDir = join(assetsDir, 'media');
const manifestPath = join(mediaDir, 'manifest.json');
expect(existsSync(manifestPath), 'assets/media/manifest.json', 'is missing. Run: python3 -I sites2/tools/media.py');
let mediaBytes = 0;
if (existsSync(manifestPath)) {
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  const listed = new Set(['manifest.json']);
  for (const item of manifest.items) {
    listed.add(item.file);
    const target = inside(mediaDir, item.file);
    const there = target !== null && existsSync(target);
    expect(there, `assets/media/${item.file}`, 'is in the manifest but missing');
    if (!there) continue;
    const buf = readFileSync(target);
    mediaBytes += buf.length;
    expect(sha256(buf) === item.sha256, `assets/media/${item.file}`, 'does not match its SHA-256 in the manifest');
    expect(typeof item.source === 'string' && item.source !== '' && /^[0-9a-f]{64}$/.test(item.source_sha256 || ''), `assets/media/${item.file}`, 'has no recorded source in the manifest');
    // WCAG 1.1.1 / 1.2.1: a picture needs a text alternative and a sound clip a transcript.
    // The logo is the exception: the templates write its alternative (or mark it decorative).
    const needsText = /\.wav$/.test(item.file) ? item.transcript : (item.id.startsWith('logo-') ? 'logo' : item.alt);
    expect(typeof needsText === 'string' && needsText.trim() !== '', `assets/media/${item.file}`, 'has no text alternative or transcript in the manifest');
  }
  // A file nobody recorded must not be published.
  for (const name of readdirSync(mediaDir)) expect(listed.has(name), `assets/media/${name}`, 'is not in the provenance manifest');
  // Every picture and clip a page uses must be a recorded one.
  for (const [file, { doc }] of pages) {
    for (const tag of doc.tags) {
      const src = tag.attrs.get('src') || '';
      const m = /assets\/media\/([^/?#]+)$/.exec(src);
      if (m) expect(listed.has(m[1]), file, `uses a media file that is not in the manifest: ${m[1]}`);
    }
  }
}
// Fonts: the vendored files and their licences travel together (OFL-1.1 requires the notice).
for (const name of ['inter-latin.woff2', 'space-grotesk-latin.woff2', 'LICENSE-inter.txt', 'LICENSE-space-grotesk.txt', 'VERSION']) {
  expect(existsSync(join(assetsDir, 'fonts', name)), `assets/fonts/${name}`, 'is missing. Run: node sites2/tools/vendor.mjs');
}

// ---------------------------------------------------------------- counts the pages quote (CWE-345)
// SECURITY: a number on the site is a claim. The pages show the fixed lower bounds from src/facts.mjs as
// "2,800+ test runs" and "220+ feature pages". Here the real folders are counted, and a bound that is higher
// than the count fails, so the site can understate but never overstate. Only names are read, never file contents.
const isCount = (n) => Number.isSafeInteger(n) && n > 0;
const boundsOk = FLOORS !== null && typeof FLOORS === 'object' && isCount(FLOORS.testRuns) && isCount(FLOORS.featurePages);
expect(boundsOk, 'src/facts.mjs', 'the lower bounds must be whole numbers above zero');
// A run that is still being recorded has a working folder whose name starts with a dot; it is not a run yet.
const runFolders = readdirSync(join(REPO, 'HistoryTest', 'runs'), { withFileTypes: true }).filter((e) => e.isDirectory() && !e.name.startsWith('.')).length;
const featurePages = readdirSync(join(REPO, 'docs', 'features')).filter((name) => name.endsWith('.md')).length;
/** How often each bound is quoted in the published pages, for the report. */
const quoted = { runs: 0, features: 0 };
/** Write a count of places in plain words: "1 time", "6 times". */
const times = (n) => `${n} time${n === 1 ? '' : 's'}`;
if (boundsOk) {
  expect(FLOORS.testRuns <= runFolders, 'src/facts.mjs', `says ${FLOORS.testRuns} or more test runs, but HistoryTest/runs/ has ${runFolders}`);
  expect(FLOORS.featurePages <= featurePages, 'src/facts.mjs', `says ${FLOORS.featurePages} or more feature pages, but docs/features/ has ${featurePages}`);
  // SECURITY: read what the published pages really say, not what the templates meant. Every "<number>+" label
  // in a page's text must be one of the two bounds and must stand beside the thing that bound counts, so a
  // page edited by hand, or a new template line, cannot quote a count that nothing checks (CWE-345).
  // A number that follows a dot (a version such as 3.11+) is not a count and is left alone.
  const runsLabel = `${FLOORS.testRuns.toLocaleString('en-US')}+`;
  const featuresLabel = `${FLOORS.featurePages.toLocaleString('en-US')}+`;
  for (const [file, { doc }] of pages) {
    for (const m of doc.text.matchAll(/(?<![\w.])\d[\d,]*\+/g)) {
      // Tags are already stripped, so "<dt>2,800+</dt><dd>test runs" reads "2,800+test runs" here.
      const after = doc.text.slice(m.index + m[0].length, m.index + m[0].length + 32);
      if (/^\s*(?:test\s+)?runs\b/.test(after)) {
        quoted.runs += 1;
        expect(m[0] === runsLabel, file, `quotes ${m[0]} test runs, but the lower bound in src/facts.mjs is ${runsLabel}`);
      } else if (/^\s*feature\s+pages\b/.test(after)) {
        quoted.features += 1;
        expect(m[0] === featuresLabel, file, `quotes ${m[0]} feature pages, but the lower bound in src/facts.mjs is ${featuresLabel}`);
      } else {
        expect(false, file, `quotes "${m[0]}" for something that has no lower bound in src/facts.mjs`);
      }
    }
  }
}

// ---------------------------------------------------------------- the release the pages speak of (CWE-345)
// SECURITY: what a page says about "alpha 4" (its known privacy fault, the Linux it needs) protects a visitor
// only while it is about the download that the page links to. So every release link must name the same release,
// and every "alpha <number>" in the text must be that one. Whoever links a new release has to go through the
// words as well; docs/features/sites2-prototype.md lists the places.
const releaseTags = new Set();
for (const { html } of pages.values()) for (const m of html.matchAll(/\/releases\/tag\/([^"'#?\s]+)/g)) releaseTags.add(unescape(m[1]));
expect(releaseTags.size === 1, 'release links', `the pages link to ${releaseTags.size} different releases (${[...releaseTags].join(', ')}); there must be exactly one`);
const releaseTag = [...releaseTags][0] || 'missing';
/** Number of the alpha the pages link to, or undefined when the release is not an alpha. */
const linkedAlpha = (/-alpha\.(\d+)$/.exec(releaseTag) || [])[1];
let alphaMentions = 0;
for (const [file, { doc }] of pages) {
  // Tags are already stripped, so "<span>Alpha 4</span><span>Two" reads "Alpha 4Two" here: take the digits only.
  for (const m of doc.text.matchAll(/\balpha\s+(\d+)/gi)) {
    alphaMentions += 1;
    expect(m[1] === linkedAlpha, file, `speaks of alpha ${m[1]}, but the release it links to is ${releaseTag}`);
  }
}
// The note has the id "alpha-<number>". A release link names it in aria-describedby, which also makes a screen
// reader read the note with the button. The page checks above make sure that the id exists on the same page.
// SECURITY: the note stands before the link. On a screen too small for both, and with the Tab key, a visitor then
// passes the note on the way to the download and never the other way round (NIST SI-5).
let releaseLinks = 0;
for (const [file, { doc }] of pages) {
  let noteSeen = false;
  for (const t of doc.tags) {
    if (!t.close && t.attrs.get('id') === `alpha-${linkedAlpha}`) noteSeen = true;
    if (t.close || t.name !== 'a' || !unescape(t.attrs.get('href') || '').includes('/releases/tag/')) continue;
    releaseLinks += 1;
    expect(noteSeen, file, 'links the release before the note that says what to know first; the note must come first');
    expect((t.attrs.get('aria-describedby') || '').split(/\s+/).includes(`alpha-${linkedAlpha}`), file, 'links the release without the note that says what to know first (aria-describedby="alpha-<number>")');
  }
}

// ---------------------------------------------------------------- the sister projects' sites (CWE-345, CWE-601)
// The four NEXUS sites link to each other from one shared list. Every page must name each site on it, with the
// list's own name and address, so a site that moves or is renamed cannot stay wrong here without a word.
// SECURITY: the list does not decide where a page may lead. A new address in it still fails the link check
// above until a person has added it to ALLOWED_PREFIXES.
let sisters = [];
try {
  const { sites } = loadEcosystem(join(REPO, 'site', 'tools', 'ecosystem.json'));
  const engine = sites.find((s) => s.id === 'engine');
  expect(engine !== undefined && engine.docs === DOCS_SITE && engine.repo === REPO_URL, 'site/tools/ecosystem.json', `must name ${DOCS_SITE} and ${REPO_URL} for the engine`);
  sisters = sites.filter((s) => s !== engine);
} catch (err) {
  // SECURITY: a list that cannot be read or is not valid fails the check, it does not skip it (fail closed).
  expect(false, 'site/tools/ecosystem.json', `could not be used: ${err.message}`);
}
for (const [file, { html }] of pages) {
  const named = new Set([...html.matchAll(/<a href="([^"]*)" rel="noopener noreferrer">([^<]*)<\/a>/g)].map((m) => `${unescape(m[2])} at ${unescape(m[1])}`));
  for (const s of sisters) expect(named.has(`${s.name} at ${s.docs}`), file, `does not link ${s.name} at ${s.docs}, as the list all NEXUS sites share does (site/tools/ecosystem.json)`);
}

// ---------------------------------------------------------------- host configuration (CWE-693, CWE-1021)
const vercel = JSON.parse(readFileSync(join(SITE, 'vercel.json'), 'utf8'));
const all = (vercel.headers || []).find((h) => h.source === '/(.*)');
expect(Boolean(all), 'vercel.json', 'has no header rule for every path');
if (all) {
  const header = new Map(all.headers.map((h) => [h.key, h.value]));
  for (const key of REQUIRED_HEADERS) expect(header.has(key), 'vercel.json', `header ${key} is missing`);
  const csp = header.get('Content-Security-Policy') || '';
  const directives = csp.split(';').map((d) => d.trim()).filter(Boolean);
  for (const d of REQUIRED_CSP) expect(directives.includes(d), 'vercel.json', `the content security policy must contain: ${d}`);
  expect(!/unsafe-inline|unsafe-eval|unsafe-hashes|\*|https?:|data:|blob:/.test(csp), 'vercel.json', 'the content security policy has an unsafe or wildcard source');
  expect(header.get('X-Content-Type-Options') === 'nosniff' && header.get('X-Frame-Options') === 'DENY', 'vercel.json', 'nosniff or frame denial is weakened');
  expect(/max-age=\d{8,}/.test(header.get('Strict-Transport-Security') || ''), 'vercel.json', 'HSTS max-age is under a year');
  // The prototype must not be indexed as if it were the public site.
  expect(/noindex/.test(header.get('X-Robots-Tag') || ''), 'vercel.json', 'X-Robots-Tag must keep noindex while this is a prototype');
}
expect(vercel.cleanUrls === false && vercel.trailingSlash === true, 'vercel.json', 'cleanUrls must be false and trailingSlash true (the pages link to folders)');
// SECURITY: a Vercel project pointed at this folder must not publish on every Git push. With this key the host
// creates no deployment on its own, so the prototype goes out on purpose or not at all (change control, NIST
// CM-3). The key is documented in docs/configuration/sites2-vercel-json.md.
expect(vercel.git !== null && typeof vercel.git === 'object' && vercel.git.deploymentEnabled === false, 'vercel.json', 'git.deploymentEnabled must be false (no automatic deployment of the prototype)');
expect(!('rewrites' in vercel) && !('redirects' in vercel) && !('functions' in vercel) && !('buildCommand' in vercel), 'vercel.json', 'has a rewrite, redirect, function or build command (the site is static files only)');
const ignore = existsSync(join(SITE, '.vercelignore')) ? readFileSync(join(SITE, '.vercelignore'), 'utf8').split('\n').map((l) => l.trim()) : [];
for (const entry of ['tools', 'src', '.generated.json', 'README.md']) expect(ignore.includes(entry), '.vercelignore', `must list ${entry}`);

// ---------------------------------------------------------------- nothing unexpected at the top level
const TOP = new Set(['index.html', '404.html', 'models', 'desktop', 'assets', 'src', 'tools', 'vercel.json', '.vercelignore', '.generated.json', 'README.md', '.gitignore']);
for (const name of readdirSync(SITE)) expect(TOP.has(name), name, 'is not an expected file or folder in sites2/');

// ---------------------------------------------------------------- report
const kib = (n) => `${Math.round(n / 1024).toLocaleString('en-US')} KiB`;
const pageBytes = [...pages.values()].reduce((n, p) => n + Buffer.byteLength(p.html), 0);
console.log(`check.mjs: ${pages.size} pages (${kib(pageBytes)}), media ${kib(mediaBytes)}, ${checks.toLocaleString('en-US')} checks`);
console.log(`check.mjs: faintest text colour pair is ${worst.pair} at ${worst.ratio.toFixed(2)}:1 (4.5:1 needed)`);
if (boundsOk) console.log(`check.mjs: the pages quote ${FLOORS.testRuns.toLocaleString('en-US')}+ test runs ${times(quoted.runs)} and ${FLOORS.featurePages.toLocaleString('en-US')}+ feature pages ${times(quoted.features)}; the repository has ${runFolders.toLocaleString('en-US')} and ${featurePages.toLocaleString('en-US')}`);
console.log(`check.mjs: every page is checked for its links to ${sisters.length} sister sites: ${sisters.map((s) => s.name).join(', ')}`);
console.log(`check.mjs: the pages link to release ${releaseTag} ${times(releaseLinks)}, beside the note on what to know first, and speak of it by number ${times(alphaMentions)}`);
if (failures.length) {
  for (const line of failures) console.error(`FAIL ${line}`);
  console.error(`check.mjs: ${failures.length} problem(s) found in ${relative(REPO, SITE)}/`);
  process.exit(1);
}
console.log('check.mjs: all checks passed');
