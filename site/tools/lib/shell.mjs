/**
 * File: site/tools/lib/shell.mjs
 * Purpose: The HTML page frame of the NEXUS documentation site: header with the
 *          primary navigation, the section sidebar, the "on this page" list, the
 *          previous / next links and the footer. Every generated page goes
 *          through `renderPage`, so the frame is identical site-wide.
 *
 * Inputs:  a page object ({ url, title, description, layout, html, toc, ... }),
 *          the sidebar tree for its section and the site configuration.
 * Outputs: one complete HTML document as a string.
 *
 * Security controls:
 *   - CWE-79: every value placed in markup or an attribute is escaped with
 *     `esc` / `escAttr`; page bodies arrive already rendered by lib/md.mjs.
 *   - CSP `script-src 'self'; style-src 'self'`: the frame has no inline script,
 *     no inline style and no event-handler attribute; scripts are same-origin
 *     files, loaded as ES modules (deferred by definition) except the tiny
 *     theme script, which must run before first paint to avoid a flash.
 *   - All links are relative, so the site also works from a sub-path or a local
 *     `python3 -m http.server`, which is how readers run the live API panels.
 *
 * Dependencies: lib/md.mjs (escaping helpers only).
 */

import { esc, escAttr } from './md.mjs';

/** Relative prefix from a page URL (for example "learn/slicing.html") back to the site root. */
export function rootOf(url) {
  const depth = url.split('/').length - 1;
  return depth === 0 ? '' : '../'.repeat(depth);
}

/** Inline SVG icons (stroke icons, sized by CSS; no external requests). */
const ICON = {
  search: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  theme: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/></svg>',
  menu: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>',
};
const LOGO_IMG = (root) => `<img src="${escAttr(root)}assets/logo.png" alt="" class="logo-mark" width="28" height="28">`;

/**
 * Sidebar HTML.
 * @param {Array<{title:string, items:Array<{title:string,url:string}>}>} groups
 * @param {string} current URL of the page being rendered
 * @param {string} root relative prefix to the site root
 */
function sidebar(groups, current, root) {
  if (!groups || !groups.length) return '';
  const parts = groups.map((g) => {
    // A group without items is a plain link (used for the other groups of a large section).
    if (!g.items || !g.items.length) {
      return g.url ? `<a class="side-link" href="${escAttr(root + g.url)}"${g.url === current ? ' aria-current="page"' : ''}>${esc(g.title)}</a>` : '';
    }
    const open = g.open !== false && (g.items.some((i) => i.url === current) || groups.length <= 8 || g.open === true);
    const items = g.items.map((i) =>
      `<li><a href="${escAttr(root + i.url)}"${i.url === current ? ' aria-current="page"' : ''}>${esc(i.title)}</a></li>`).join('');
    return `<details class="side-group"${open ? ' open' : ''}><summary>${esc(g.title)} <span class="count">${g.items.length}</span></summary><ul>${items}</ul></details>`;
  }).join('\n');
  return `<nav class="side" id="side" aria-label="Section">${parts}</nav>`;
}

/** "On this page" list from the collected h2 / h3 headings. */
function toc(entries) {
  const list = (entries || []).filter((e) => e.level === 2 || e.level === 3);
  if (list.length < 3) return '';
  const items = list.map((e) => `<li class="toc-l${e.level}"><a href="#${escAttr(e.id)}">${esc(e.text)}</a></li>`).join('');
  return `<nav class="toc" aria-label="On this page"><p class="toc-title">On this page</p><ul>${items}</ul></nav>`;
}

/**
 * Render one page.
 * @param {object} page    { url, title, description, layout: 'doc'|'wide'|'app', html, toc, section,
 *                           prev, next, source, scripts: string[], badge, crumbs }
 * @param {object} site    { name, description, nav: [{title,url,match}], repo }
 * @param {Array}  groups  sidebar groups for the page's section (may be empty)
 * @returns {string} HTML document
 */
export function renderPage(page, site, groups) {
  const root = rootOf(page.url);
  const nav = site.nav.map((n) => {
    const here = page.section === n.match;
    return `<a href="${escAttr(root + n.url)}"${here ? ' aria-current="true"' : ''}>${esc(n.title)}</a>`;
  }).join('');
  const side = page.layout === 'wide' ? '' : sidebar(groups, page.url, root);
  const tocHtml = page.layout === 'doc' && page.showToc !== false ? toc(page.toc) : '';
  const scripts = ['assets/site.js', ...(page.scripts || [])]
    .map((s) => `<script type="module" src="${escAttr(root + s)}"></script>`).join('\n');
  const crumbs = (page.crumbs || []).map((c) => c.url
    ? `<a href="${escAttr(root + c.url)}">${esc(c.title)}</a>` : `<span>${esc(c.title)}</span>`).join('<span class="sep">/</span>');
  const pager = (page.prev || page.next) ? `<nav class="pager" aria-label="Previous and next page">` +
    (page.prev ? `<a class="pager-prev" href="${escAttr(root + page.prev.url)}"><span>Previous</span>${esc(page.prev.title)}</a>` : '<span></span>') +
    (page.next ? `<a class="pager-next" href="${escAttr(root + page.next.url)}"><span>Next</span>${esc(page.next.title)}</a>` : '<span></span>') +
    `</nav>` : '';
  // Rendered repository documents name their source file. The commit is NOT printed here: it would change every
  // generated page on every rebuild. The build stamp lives on the roadmap page (roadmap/index.html#build).
  const source = page.source
    ? `<p class="page-source">Rendered from <a class="src-link" rel="noopener noreferrer" href="${escAttr(site.repo + '/blob/main/' + page.source)}"><code>${esc(page.source)}</code></a> in the repository. The repository is private at the moment, so that link needs access.</p>`
    : '';
  const title = page.url === 'index.html' ? `${site.name}: ${page.title}` : `${page.title} · ${site.name}`;

  return `<!doctype html>
<html lang="en" data-theme="dark" data-layout="${escAttr(page.layout)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<meta name="description" content="${escAttr(page.description || site.description)}">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" content="#0b0f17">
<meta property="og:title" content="${escAttr(page.title)}">
<meta property="og:description" content="${escAttr(page.description || site.description)}">
<meta property="og:type" content="website">
<link rel="icon" href="${root}favicon.png" type="image/png">
<link rel="icon" href="${root}favicon.ico" sizes="any">
<link rel="stylesheet" href="${root}assets/site.css">
<script src="${root}assets/theme.js"></script>
</head>
<body data-root="${escAttr(root)}" data-section="${escAttr(page.section || '')}"${side ? '' : ' data-noside'}${tocHtml ? '' : ' data-notoc'}>
<a class="skip" href="#main">Skip to content</a>
<header class="top">
  <div class="top-in">
    <a class="brand" href="${root}index.html">${LOGO_IMG(root)}<span class="brand-name">NEXUS <span>Engine</span></span></a>
    <button class="icon-btn nav-toggle" type="button" aria-expanded="false" aria-controls="primary" aria-label="Menu">${ICON.menu}</button>
    <nav class="primary" id="primary" aria-label="Primary">${nav}</nav>
    <div class="top-tools">
      <button class="search-btn" type="button" data-search-open aria-label="Search the site"><span class="search-ico">${ICON.search}</span><span class="search-txt">Search</span><kbd>/</kbd></button>
      <button class="icon-btn" type="button" data-theme-toggle aria-label="Switch between dark and light theme">${ICON.theme}</button>
      <a class="gh" rel="noopener noreferrer" href="${escAttr(site.repo)}">GitHub</a>
    </div>
  </div>
</header>
<div class="shell">
${side}
<main id="main" class="main">
${side ? '<button class="btn side-toggle" type="button" aria-expanded="false" aria-controls="side">Pages in this section</button>' : ''}
${crumbs ? `<p class="crumbs">${crumbs}</p>` : ''}
<article class="content prose">
${page.html}
</article>
${source}
${pager}
</main>
${tocHtml}
</div>
<footer class="foot">
  <div class="foot-in">
    <div class="foot-col"><p class="foot-brand">${LOGO_IMG(root)} NEXUS Engine</p>
      <p>Local-first AI infrastructure: agent middleware, a native model runtime, its own model formats and a peer network. Dual licensed MIT or Apache-2.0.</p>
      <p class="foot-meta">This site is static: it sets no cookies, loads nothing from other origins and sends nothing anywhere. Live API panels talk only to an engine on your own computer. <a href="${root}roadmap/index.html#build">Build details</a>.</p></div>
    <div class="foot-col"><p class="foot-h">Learn</p><a href="${root}learn/index.html">Guides</a><a href="${root}tutorials/index.html">Tutorials</a><a href="${root}examples/index.html">Example apps</a><a href="${root}lab/index.html">Visual lab</a></div>
    <div class="foot-col"><p class="foot-h">Reference</p><a href="${root}api/index.html">HTTP API</a><a href="${root}reference/index.html">Documentation</a><a href="${root}reference/configuration/environment-variables.html">Environment variables</a><a href="${root}learn/glossary.html">Glossary</a></div>
    <div class="foot-col"><p class="foot-h">Project</p><a href="${root}benchmarks/index.html">Benchmarks</a><a href="${root}test-history/index.html">TestHistory archive</a><a href="${root}roadmap/index.html">Roadmap and status</a><a href="${root}gallery/index.html">Screenshots</a><a href="${root}learn/credits.html">Credits &amp; licences</a></div>
    <div class="foot-col"><p class="foot-h">NEXUS Ecosystem</p><a rel="noopener noreferrer" href="https://p2p-ai-docs.vercel.app/">NEXUS P2P Network (Docs)</a><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-network">NEXUS P2P Network (GitHub)</a><a rel="noopener noreferrer" href="https://nexus-p2p-ide-docs.vercel.app/">NEXUS P2P IDE (Docs)</a><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-ide">NEXUS P2P IDE (GitHub)</a><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-private">NEXUS P2P Private (GitHub)</a></div>
  </div>
</footer>
<dialog class="search-dialog" id="search-dialog" aria-label="Search">
  <form method="dialog" class="search-form"><input type="search" id="search-input" placeholder="Search guides, reference, API routes, task ids…" autocomplete="off" spellcheck="false" aria-label="Search query"><button class="btn" value="close">Close</button></form>
  <div class="search-results" id="search-results" role="listbox" aria-label="Results"></div>
  <p class="search-hint">Type at least two letters. Enter opens the first result. Search runs in your browser on an index file from this site.</p>
</dialog>
${scripts}
</body>
</html>
`;
}
