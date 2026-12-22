/**
 * File: sites2/src/layout.mjs
 * Purpose: the page frame shared by every sites2 page (document head, announcement line,
 *          header with navigation, footer) and the link table the templates use.
 *
 * Inputs:  the page's title, description, body HTML, its relative root, the build facts and
 *          the sister projects' sites (read by tools/build.mjs from the list that all four
 *          NEXUS sites share, site/tools/ecosystem.json).
 * Outputs: one complete HTML document as a string.
 *
 * Trust boundary: body HTML comes from the page templates (trusted source code); facts,
 *          titles and the sister sites' names and addresses are escaped here.
 *
 * Security controls:
 *   - CSP (OWASP ASVS V14.4, CWE-1021): the document carries no inline script, no inline
 *     style and no event-handler attribute, so it runs under `script-src 'self';
 *     style-src 'self'` (set in sites2/vercel.json). Styles and scripts are same-origin files.
 *   - CWE-829: fonts, pictures and scripts are loaded from the site's own origin only.
 *   - CWE-601: outbound links come from LINKS below or from the shared list of sister sites,
 *     and carry rel="noopener noreferrer". Neither decides where a page may lead: the
 *     allow-list in tools/check.mjs does, and it refuses any other place.
 *   - `robots: noindex`: this is a prototype; it must not be indexed as the public site.
 *
 * Dependencies: ./lib.mjs.
 */

import { esc } from './lib.mjs';

/**
 * This project's own places outside the site. The sister projects' sites are not kept here:
 * they come from the list all four NEXUS sites share. tools/check.mjs refuses any other host.
 */
export const LINKS = {
  docs: 'https://nexus-engine-docs-sigma.vercel.app/',
  repo: 'https://github.com/Shatoshinakamoto/nexus-engine',
  release: 'https://github.com/Shatoshinakamoto/nexus-engine/releases/tag/v0.1.0-alpha.4',
  releases: 'https://github.com/Shatoshinakamoto/nexus-engine/releases',
};

/** Primary navigation. `key` marks the current page; `ext` marks a link that leaves the site. */
const NAV = [
  { key: 'models', label: 'Models', href: 'models/' },
  { key: 'desktop', label: 'Desktop', href: 'desktop/' },
  { key: 'research', label: 'Research', href: '#research' , home: true },
  { key: 'evidence', label: 'Evidence', href: '#evidence', home: true },
  { key: 'docs', label: 'Docs', href: LINKS.docs, ext: true },
];

const ICON_MENU = '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M4 7h16M4 12h16M4 17h16"/></svg>';
const ICON_THEME = '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
const ICON_ON = '<svg class="arrow" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M5 12h14M13 6l6 6-6 6"/></svg>';
const ICON_OUT = '<svg class="out" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M7 17 17 7M9 7h8v8"/></svg>';

/**
 * Render a complete page.
 * @param {object} p
 * @param {string} p.title text for <title> (the site name is appended)
 * @param {string} p.description one-sentence page description
 * @param {string} p.root relative path to the site root: '' for the home page, '../' below it
 * @param {string} p.active NAV key of the current page, or 'home'
 * @param {string} p.body trusted HTML for <main>
 * @param {{runsLabel: string}} p.facts build facts shown in the footer (a fixed lower bound from src/facts.mjs, so pages stay stable)
 * @param {Array<{name: string, docs: string}>} p.sisters name and address of each sister project's site, in the order of the shared list
 * @returns {string} the HTML document
 */
export function page({ title, description, root, active, body, facts, sisters }) {
  const href = (item) => (item.ext ? item.href : item.home ? `${root}${item.href.startsWith('#') ? (active === 'home' ? item.href : `index.html${item.href}`) : item.href}` : `${root}${item.href}`);
  const nav = NAV.map((item) => {
    const current = item.key === active ? ' aria-current="page"' : '';
    const ext = item.ext ? ` rel="noopener noreferrer"` : '';
    return `<li><a href="${esc(href(item))}"${current}${ext}>${esc(item.label)}${item.ext ? ICON_OUT : ''}</a></li>`;
  }).join('');
  const home = active === 'home' ? '#top' : `${root}index.html`;
  // SECURITY: every download button leads to the one section that names what to know before using the download
  // (its privacy fault, the Linux it needs) and holds the only link to the release. check.mjs fails if a page
  // links the release from anywhere else (CWE-345, NIST SI-5).
  const download = active === 'home' ? '#get' : `${root}index.html#get`;
  // SECURITY: names and addresses come from a data file, so both are encoded for HTML (CWE-79).
  const sisterLinks = sisters.map((s) => `<li><a href="${esc(s.docs)}" rel="noopener noreferrer">${esc(s.name)}</a></li>`).join('\n      ');
  return `<!doctype html>
<html lang="en" class="no-js">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · NEXUS Engine</title>
<meta name="description" content="${esc(description)}">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#070912">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#f3f4f8">
<link rel="icon" type="image/png" href="${root}assets/media/logo-64.png">
<link rel="apple-touch-icon" href="${root}assets/media/logo-192.png">
<link rel="preload" href="${root}assets/fonts/space-grotesk-latin.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="${root}assets/fonts/inter-latin.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${root}assets/site.css">
<script src="${root}assets/theme.js"></script>
<script src="${root}assets/site.js" defer></script>
</head>
<body id="top">
<a class="skip" href="#main">Skip to the content</a>
<p class="announce"><a href="${download}"><span class="announce-tag">Alpha 4</span><span>Pre-release engine builds for Windows, Linux and macOS are out. They are unsigned.&nbsp;${ICON_ON}</span></a></p>
<header class="top" data-top>
  <div class="top-in wrap">
    <a class="brand" href="${home}" aria-label="NEXUS Engine, home"><img src="${root}assets/media/logo-64.png" width="64" height="64" alt=""><span class="brand-name">NEXUS<span> Engine</span></span></a>
    <button type="button" class="icon-btn nav-toggle" aria-expanded="false" aria-controls="site-nav" data-nav-toggle><span class="sr">Menu</span>${ICON_MENU}</button>
    <nav id="site-nav" class="nav" aria-label="Main" data-nav>
      <ul>${nav}</ul>
      <div class="nav-cta">
        <button type="button" class="icon-btn" data-theme-toggle hidden><span class="sr" data-theme-label>Switch between dark and light</span>${ICON_THEME}</button>
        <a class="btn btn-ghost btn-sm" href="${LINKS.repo}" rel="noopener noreferrer">GitHub</a>
        <a class="btn btn-sm" href="${download}">Get the alpha</a>
      </div>
    </nav>
  </div>
</header>
<main id="main">
${body}
</main>
<footer class="foot">
  <div class="wrap foot-grid">
    <div class="foot-brand">
      <a class="brand" href="${home}" aria-label="NEXUS Engine, home"><img src="${root}assets/media/logo-64.png" width="64" height="64" alt="" loading="lazy"><span class="brand-name">NEXUS<span> Engine</span></span></a>
      <p>A local-first AI engine with its own native runtime. Open source under MIT or Apache-2.0.</p>
      <p class="foot-proto mono">Prototype (sites2) · not the live site · no tracking, no cookies</p>
    </div>
    <nav aria-label="Product"><h2>Product</h2><ul>
      <li><a href="${root}models/">Models</a></li>
      <li><a href="${root}desktop/">NEXUS Desktop</a></li>
      <li><a href="${LINKS.releases}" rel="noopener noreferrer">Releases</a></li>
      <li><a href="${LINKS.docs}tutorials/" rel="noopener noreferrer">Tutorials</a></li>
      <li><a href="${LINKS.docs}api/" rel="noopener noreferrer">API reference</a></li>
    </ul></nav>
    <nav aria-label="Research"><h2>Research</h2><ul>
      <li><a href="${LINKS.docs}learn/mid-prompt-injection.html" rel="noopener noreferrer">Mid-prompt injection</a></li>
      <li><a href="${LINKS.docs}learn/sweep-modes.html" rel="noopener noreferrer">Grounded sweeps</a></li>
      <li><a href="${LINKS.docs}learn/big-models.html" rel="noopener noreferrer">Models bigger than memory</a></li>
      <li><a href="${LINKS.docs}learn/generative-cortex.html" rel="noopener noreferrer">Pictures, music and speech</a></li>
      <li><a href="${LINKS.docs}lab/" rel="noopener noreferrer">Visual Lab (example numbers)</a></li>
    </ul></nav>
    <nav aria-label="Evidence"><h2>Evidence</h2><ul>
      <li><a href="${LINKS.docs}test-history/" rel="noopener noreferrer">Test history (${esc(facts.runsLabel)} runs)</a></li>
      <li><a href="${LINKS.docs}benchmarks/" rel="noopener noreferrer">Benchmarks</a></li>
      <li><a href="${LINKS.docs}roadmap/" rel="noopener noreferrer">Roadmap and status</a></li>
      <li><a href="${LINKS.repo}/blob/main/SECURITY.md" rel="noopener noreferrer">Security policy</a></li>
    </ul></nav>
    <nav aria-label="Ecosystem"><h2>Ecosystem</h2><ul>
      <li><a href="${LINKS.repo}" rel="noopener noreferrer">Source on GitHub</a></li>
      ${sisterLinks}
      <li><a href="${LINKS.docs}learn/credits.html" rel="noopener noreferrer">Credits and licences</a></li>
    </ul></nav>
  </div>
</footer>
</body>
</html>
`;
}
