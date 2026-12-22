/**
 * File: site/tools/lib/gen.mjs
 * Purpose: Build-time generators for the site pages. A page writes
 *
 *              ```gen struct name=RetrievalProfile
 *              ```
 *
 *          and this file returns the HTML: a table of the struct's fields read
 *          from the Rust source at build time. The point is accuracy: limits,
 *          configuration keys, routes, environment variables and task status are
 *          taken from the code and the generated census, never retyped by hand.
 *
 * Inputs:  the build context (sources, API description, roadmap data, published
 *          documents, site pages, gallery list, recorded transcripts).
 * Outputs: HTML strings.
 *
 * Security controls:
 *   - CWE-79: every value read from a file is escaped with `esc` / `escAttr`
 *     before it enters markup; doc comments go through markdown-it with raw
 *     HTML disabled.
 *   - CWE-22: `gen source` reads only files below the repository root and only
 *     paths that match an allow-list of prefixes (source code and site examples).
 *   - CWE-200: `gen source` refuses dot-files and anything that looks like a key
 *     or an environment file.
 *
 * Dependencies: markdown-it (doc-comment snippets), lib/md.mjs helpers.
 */

import MarkdownIt from 'markdown-it';
import { existsSync, readFileSync } from 'node:fs';
import { join, posix } from 'node:path';
import { esc, escAttr, highlight } from './md.mjs';
import { findStruct, findEnum, findConst, relatedTypes } from './api.mjs';
import { STATUS } from './roadmap.mjs';
import { relUrl, docResolvers, REFERENCE_GROUPS } from './docs.mjs';
import { benchmarkGenerators } from './benchmarks.mjs';

const snippetMd = new MarkdownIt({ html: false, linkify: false });
// Links inside snippets: when the caller passes a resolver (for example the plan file a task
// row came from), relative links are mapped to site pages or GitHub; otherwise a relative link
// would point nowhere on the site, so it is shown as plain text instead of a dead link.
// SECURITY: only http(s) and mailto stay clickable without a resolver (CWE-79, javascript: URLs).
const defaultSnippetLink = snippetMd.renderer.rules.link_open || ((t, i, o, e, self) => self.renderToken(t, i, o));
snippetMd.renderer.rules.link_open = (tokens, idx, o, env, self) => {
  const t = tokens[idx];
  const href = t.attrGet('href') || '';
  if (env && env.resolveLink) {
    const res = env.resolveLink(href);
    t.attrSet('href', res.href);
    if (res.external || res.source) t.attrSet('rel', 'noopener noreferrer');
    if (res.source) t.attrSet('class', 'src-link');
  } else if (!/^(https?:|mailto:)/i.test(href)) {
    t.attrSet('href', '#');
    t.attrSet('data-dead', '');
  } else {
    t.attrSet('rel', 'noopener noreferrer');
  }
  return defaultSnippetLink(tokens, idx, o, env, self);
};

/**
 * Render a short Markdown snippet (a Rust doc comment, a task cell) to inline HTML.
 * @param {string} text  Markdown source; raw HTML is disabled.
 * @param {object} [env] optional { resolveLink(href) -> {href, external, source} }.
 */
export function snippet(text, env) {
  return snippetMd.renderInline(String(text || ''), env || {});
}

/** Render a multi-paragraph doc comment. `# Heading` lines of rustdoc become bold lead-ins. */
export function docBlock(text) {
  const src = String(text || '').replace(/^#+\s+(.+)$/gm, '**$1.**');
  return snippetMd.render(src);
}

/** Stable anchor id of a route on the API reference page. */
export function routeAnchor(method, path) {
  return `${method.toLowerCase()}-${path.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-+|-+$/g, '').toLowerCase()}`;
}

/** Status badge in the project's vocabulary. */
export function statusBadge(key) {
  const s = STATUS.find((x) => x.key === key);
  return s ? `<span class="status status-${s.key}" title="${escAttr(s.help)}">${esc(s.label)}</span>` : '';
}

/** Files `gen source` may show. SECURITY: allow-list of prefixes, deny-list of sensitive names (CWE-22, CWE-200). */
const SOURCE_PREFIXES = ['crates/', 'packages/', 'scripts/', 'site/examples/', 'site/assets/', 'site/tools/', 'tests/', 'claude-ui/', 'claude-rust/', 'claude-electron/', 'docs/', 'Cargo.toml'];
const SOURCE_DENY = /(^|\/)\.|\.env|\.pem$|\.key$|\.pk8$|\.p12$|secret|credential|token\.json/i;

/** One table of struct fields. */
function fieldsTable(st, ctx) {
  if (!st || !st.fields.length) return '';
  const rows = st.fields.map((f) =>
    `<tr><td><code>${esc(f.name)}</code>${f.alias ? `<br><span class="muted">alias <code>${esc(f.alias)}</code></span>` : ''}</td>` +
    `<td><code class="ty">${esc(f.type)}</code></td>` +
    `<td>${f.optional ? '<span class="chip">optional</span>' : '<span class="chip chip-req">required</span>'}</td>` +
    `<td>${snippet(f.doc)}</td></tr>`).join('');
  return `<div class="table-wrap"><table class="fields"><thead><tr><th>Field</th><th>Rust type</th><th></th><th>Meaning (from the source comment)</th></tr></thead><tbody>${rows}</tbody></table></div>` +
    `<p class="src-note">Read from <a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${st.file}#L${st.line}`)}"><code>${esc(st.file)}</code></a>, <code>struct ${esc(st.name)}</code>${st.strict ? '. The server refuses a body that contains a field not listed here (<code>deny_unknown_fields</code>).' : '.'}</p>`;
}

/** Allowed values of an enum. */
function enumTable(en, ctx) {
  const rows = en.values.map((v) => `<tr><td><code>${esc(v.name)}</code></td><td>${snippet(v.doc)}</td></tr>`).join('');
  return `<div class="table-wrap"><table class="fields"><thead><tr><th>Value</th><th>Meaning (from the source comment)</th></tr></thead><tbody>${rows}</tbody></table></div>` +
    `<p class="src-note">Read from <a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${en.file}#L${en.line}`)}"><code>${esc(en.file)}</code></a>, <code>enum ${esc(en.name)}</code>.</p>`;
}

/** Nested types of a request body, as collapsible blocks. */
export function relatedBlocks(related, ctx) {
  return (related || []).map((t) => (t.kind === 'struct'
    ? `<details class="fold"><summary>Object <code>${esc(t.name)}</code>${t.doc ? ` <span class="muted">${snippet(t.doc)}</span>` : ''}</summary><div class="fold-body">${fieldsTable(t, ctx)}</div></details>`
    : `<details class="fold"><summary>Allowed values of <code>${esc(t.name)}</code>${t.doc ? ` <span class="muted">${snippet(t.doc)}</span>` : ''}</summary><div class="fold-body">${enumTable(t, ctx)}</div></details>`)).join('\n');
}

export { fieldsTable, enumTable };

/**
 * Create the generator function used as `env.gen` by lib/md.mjs.
 * @param {object} ctx build context (see build.mjs)
 * @returns {(name: string, info: object, body: string, env?: object) => string}
 */
export function makeGenerators(ctx) {
  const need = (cond, msg) => { if (!cond) throw new Error(`gen: ${msg}`); };
  const linkEnvFor = (src, env) => (env && env.pageUrl
    ? docResolvers({ src, url: env.pageUrl }, ctx.published, { repo: ctx.repo, repoUrl: ctx.repoUrl, screenshots: new Set(), warn: () => {} })
    : null);

  const G = {
    ...(ctx.benchmarks ? benchmarkGenerators(ctx) : {}),
    /** Cards or a list of the pages of a section (optionally one sidebar group). */
    pages(info, _b, env) {
      const list = ctx.pages.filter((p) => p.section === info.section && !p.isIndex && (!info.group || p.group === info.group) && !p.hidden);
      need(list.length, `no pages in section ${info.section}${info.group ? ` group ${info.group}` : ''}`);
      list.sort((a, b) => a.sort - b.sort);
      if (info.style === 'list') {
        return `<ul class="page-list">${list.map((p) => `<li><a href="${escAttr(relUrl(env.pageUrl, p.url))}">${esc(p.title)}</a>${p.description ? ` <span class="muted">${esc(p.description)}</span>` : ''}</li>`).join('')}</ul>`;
      }
      return `<div class="cards">${list.map((p) => `<a class="card" href="${escAttr(relUrl(env.pageUrl, p.url))}">` +
        `${p.kicker ? `<span class="card-kicker">${esc(p.kicker)}</span>` : ''}<span class="card-title">${esc(p.title)}</span>` +
        `<span class="card-text">${esc(p.description || '')}</span>${p.status ? statusBadge(p.status) : ''}</a>`).join('')}</div>`;
    },

    /** A real file from the repository, shown as code. */
    source(info) {
      const path = posix.normalize(info.path || '');
      // SECURITY: stay inside the allow-listed folders and never show key or environment files (CWE-22, CWE-200).
      need(!path.startsWith('..') && !path.startsWith('/') && SOURCE_PREFIXES.some((p) => path.startsWith(p)), `source path not allowed: ${path}`);
      need(!SOURCE_DENY.test(path), `source path refused: ${path}`);
      const abs = join(ctx.repo, path);
      need(existsSync(abs), `source file not found: ${path}`);
      let lines = readFileSync(abs, 'utf8').replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n');
      const from = info.from ? Number(info.from) : 1;
      const to = info.to ? Number(info.to) : lines.length;
      lines = lines.slice(from - 1, to);
      const ext = path.split('.').pop();
      const lang = info.lang || ext;
      const title = info.title || path.replace(/^site\//, '');
      const range = info.from ? `#L${from}-L${to}` : '';
      return `<div class="code code-file" data-lang="${escAttr(lang)}" data-title="${escAttr(title)}"><div class="code-title">${esc(title)}` +
        `${info.from ? ` <span class="muted">lines ${from} to ${to}</span>` : ''}</div>` +
        `<button class="copy" type="button" data-copy aria-label="Copy code">Copy</button>` +
        `<pre><code class="hljs">${highlight(lines.join('\n'), lang)}</code></pre></div>` +
        `<p class="src-note">This is the real file <a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${path}${range}`)}"><code>${esc(path)}</code></a>, read at build time.</p>\n`;
    },

    /** Fields of a Rust struct (a request body or a configuration file). */
    struct(info) {
      const st = findStruct(ctx.sources, info.name, info.crate ? [`crates/${info.crate}/`] : []);
      need(st, `struct ${info.name} not found`);
      const related = info.nested === 'no' ? [] : relatedTypes(ctx.sources, st, []);
      return fieldsTable(st, ctx) + relatedBlocks(related, ctx);
    },

    /** Allowed values of a Rust enum. */
    enum(info) {
      const en = findEnum(ctx.sources, info.name, info.crate ? [`crates/${info.crate}/`] : []);
      need(en, `enum ${info.name} not found (or its variants carry data)`);
      return enumTable(en, ctx);
    },

    /** Named constants with their values, read from the source. */
    consts(info) {
      const names = String(info.names || '').split(',').map((s) => s.trim()).filter(Boolean);
      need(names.length, 'consts needs names=A,B');
      const rows = names.map((n) => {
        const c = findConst(ctx.sources, n, info.file);
        need(c, `const ${n} not found${info.file ? ` in ${info.file}` : ''}`);
        return `<tr><td><code>${esc(c.name)}</code></td><td><code>${esc(c.value)}</code></td><td>${snippet(c.doc)}</td>` +
          `<td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${c.file}#L${c.line}`)}"><code>${esc(c.file.replace(/^crates\//, ''))}</code></a></td></tr>`;
      }).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Constant</th><th>Value in the code</th><th>Meaning (from the source comment)</th><th>File</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    /** Routes of one family, linked to the API reference. */
    routes(info, _b, env) {
      const svc = ctx.api.services.find((s) => s.id === (info.service || 'runtime'));
      need(svc, `unknown service ${info.service}`);
      const prefixes = String(info.prefix || '').split(',').map((s) => s.trim()).filter(Boolean);
      const list = svc.routes.filter((r) => prefixes.some((p) => r.path === p || r.path.startsWith(p)));
      need(list.length, `no ${svc.id} routes under ${info.prefix}`);
      const page = relUrl(env.pageUrl, `api/${svc.id}.html`);
      const rows = list.map((r) => {
        const text = (r.doc || r.fallback || r.comment || '').split('\n')[0];
        return `<tr><td><span class="verb verb-${r.method.toLowerCase()}">${r.method}</span></td>` +
          `<td><a href="${escAttr(`${page}#${routeAnchor(r.method, r.path)}`)}"><code>${esc(r.path)}</code></a></td>` +
          `<td>${r.management ? '<span class="chip chip-warn">management</span>' : '<span class="chip">open on loopback</span>'}</td>` +
          `<td>${snippet(text)}</td></tr>`;
      }).join('');
      return `<div class="table-wrap"><table class="fields routes-table"><thead><tr><th>Method</th><th>Path on the ${esc(svc.title.toLowerCase())} (port ${svc.port})</th><th>Access</th><th>What it does</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    /**
     * Every route of one service as a folded list, each linked to its entry in the API reference.
     * The home page uses it for the proxy: `scripts/coverage-audit.py --check` (the CI job "Scope coverage
     * audit") requires every proxy route to be named on site/index.html. The list comes from the same parse of
     * the Rust source as the API pages, so it cannot fall behind the code, and it needs no hand edit of the
     * generated page.
     * SECURITY: paths and titles are escaped (CWE-79). No inline style: the site's CSP is `style-src 'self'`.
     * @param {{service?: string}} info `service` is "proxy" (default) or "runtime".
     */
    'route-index'(info, _b, env) {
      const svc = ctx.api.services.find((s) => s.id === (info.service || 'proxy'));
      need(svc, `unknown service ${info.service}`);
      need(svc.routes.length, `no routes found for ${svc.id}`);
      const page = relUrl(env.pageUrl, `api/${svc.id}.html`);
      const items = svc.routes.map((r) =>
        `<li><span class="verb verb-${r.method.toLowerCase()}">${r.method}</span> ` +
        `<a href="${escAttr(`${page}#${routeAnchor(r.method, r.path)}`)}"><code>${esc(r.path)}</code></a></li>`).join('');
      return `<details class="route-index"><summary>All ${svc.routes.length} routes of the ${esc(svc.title.toLowerCase())} (port ${svc.port})</summary>` +
        `<ul>${items}</ul></details>\n`;
    },

    /** Environment variables whose names start with a prefix, read from the source scan. */
    env(info) {
      const prefixes = String(info.prefix || '').split(',').map((s) => s.trim()).filter(Boolean);
      const names = String(info.names || '').split(',').map((s) => s.trim()).filter(Boolean);
      const list = [...ctx.env].filter(([n]) => names.includes(n) || prefixes.some((p) => n.startsWith(p)));
      need(list.length, `no environment variables match ${info.prefix || info.names}`);
      const rows = list.map(([n, e]) => `<tr><td><code>${esc(n)}</code>${e.testOnly ? '<br><span class="chip">tests only</span>' : ''}</td><td>${snippet(e.doc)}</td>` +
        `<td>${e.files.slice(0, 3).map((f) => `<a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${f.file}#L${f.line}`)}"><code>${esc(f.file.replace(/^crates\//, ''))}:${f.line}</code></a>`).join('<br>')}</td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Variable</th><th>Comment at its first use in the code</th><th>Read in</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    /** Legend of the status vocabulary. */
    'status-legend': () => `<div class="table-wrap"><table class="fields"><thead><tr><th>Label</th><th>What it means on this site</th></tr></thead><tbody>${
      STATUS.map((s) => `<tr><td>${statusBadge(s.key)}</td><td>${esc(s.help)}</td></tr>`).join('')}</tbody></table></div>\n`,

    /** Summary row per feature plan. */
    'plan-summary': (_i, _b, env) => {
      const head = STATUS.map((s) => `<th>${esc(s.label)}</th>`).join('');
      const rows = ctx.roadmap.plans.map((p) => {
        const doc = ctx.published.get(p.file);
        return `<tr><td><a href="${escAttr(relUrl(env.pageUrl, `roadmap/tasks.html`))}#plan-${p.key.toLowerCase()}"><strong>${esc(p.key)}</strong></a> ${esc(p.title)}` +
          `${doc ? ` <a class="muted" href="${escAttr(relUrl(env.pageUrl, doc))}">plan</a>` : ''}</td><td class="num">${p.rows.length}</td>` +
          STATUS.map((s) => `<td class="num${p.counts[s.key] ? '' : ' zero'}">${p.counts[s.key]}</td>`).join('') + '</tr>';
      }).join('');
      const t = ctx.roadmap.featureCounts;
      const total = ctx.roadmap.plans.reduce((n, p) => n + p.rows.length, 0);
      return `<div class="table-wrap"><table class="fields status-table"><thead><tr><th>Plan</th><th>Tasks</th>${head}</tr></thead><tbody>${rows}` +
        `<tr class="total"><td><strong>All ${ctx.roadmap.plans.length} feature plans</strong></td><td class="num">${total}</td>${STATUS.map((s) => `<td class="num">${t[s.key]}</td>`).join('')}</tr></tbody></table></div>\n`;
    },

    /** M1..M10+ project milestones read live from PROJECT.md. */
    milestones(_i, _b, env) {
      const list = ctx.roadmap.milestones || [];
      if (!list.length) return '<p class="muted">No milestone rows found in PROJECT.md.</p>\n';
      const linkEnv = linkEnvFor('PROJECT.md', env);
      const rows = list.map((m) => `<tr><td><code>${esc(m.id)}</code></td><td>${snippet(m.name, linkEnv)}</td><td>${snippet(m.scope, linkEnv)}</td><td><code>${esc(m.deps)}</code></td><td>${snippet(m.status, linkEnv)}</td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Milestone</th><th>Title</th><th>Scope &amp; Evidence</th><th>Dependencies</th><th>Status in PROJECT.md</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    /** Full-stack capability matrix F-01..F-NN read live from PROJECT.md. */
    capabilities(_i, _b, env) {
      const list = ctx.roadmap.capabilities || [];
      if (!list.length) return '<p class="muted">No capability rows found in PROJECT.md.</p>\n';
      const linkEnv = linkEnvFor('PROJECT.md', env);
      const rows = list.map((c) => `<tr><td><code>${esc(c.id)}</code></td><td>${snippet(c.name, linkEnv)}</td><td>${snippet(c.summary, linkEnv)}</td><td><code>${esc(c.milestone)}</code></td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>ID</th><th>Capability</th><th>Description</th><th>Milestone</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    /** Desktop UI parity checklist UIP-01..UIP-13 read from DESKTOP-UI-PORT-GOALS.md. */
    'uip-goals': (_i, _b, env) => {
      const list = ctx.roadmap.uipGoals || [];
      if (!list.length) return '<p class="muted">No UIP parity goals found.</p>\n';
      const linkEnv = linkEnvFor('docs/roadmap/DESKTOP-UI-PORT-GOALS.md', env);
      const done = list.filter((x) => x.done).length;
      const rows = list.map((u) => `<tr><td><code>${esc(u.id)}</code></td><td>${u.done ? statusBadge('tested') : statusBadge('planned')}</td><td>${snippet(u.text, linkEnv)}</td></tr>`).join('');
      return `<p>${done} of ${list.length} legacy Desktop UI parity goals ported into <code>claude-ui/</code> + <code>claude-rust/</code>.</p>\n` +
        `<div class="table-wrap"><table class="fields"><thead><tr><th>Goal</th><th>Status</th><th>Scope</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    /** N1..N10 / M9 / M10 / UNX-P0..P9 phased plan & checklists from docs/roadmap/NXLLM-ROADMAP.md. */
    'roadmap-nxllm': (_i, _b, env) => {
      const nx = ctx.roadmap.nxllm;
      if (!nx || (!nx.phases.length && !nx.checklist.length)) {
        return '<p class="muted">No NXLLM phased roadmap entries found.</p>\n';
      }
      const linkEnv = linkEnvFor('docs/roadmap/NXLLM-ROADMAP.md', env);
      const bar = statusBar({ verified: 0, tested: nx.done, untested: 0, partial: 0, blocked: 0, planned: nx.open });
      const phaseRows = nx.phases.map((p) => {
        const pDone = p.items.filter((i) => i.done).length;
        const countCell = p.items.length ? `${pDone} / ${p.items.length} checked` : 'narrative phase';
        return `<tr><td><code>${esc(p.id)}</code></td><td>${snippet(p.title, linkEnv)}</td><td class="num">${esc(countCell)}</td><td>${snippet(p.exitGate || 'See phase plan', linkEnv)}</td></tr>`;
      }).join('');
      const checkRows = nx.checklist.map((item) =>
        `<tr><td><code>${esc(item.phase)}</code></td><td>${item.done ? statusBadge('tested') : statusBadge('planned')}</td><td>${snippet(item.text, linkEnv)}</td></tr>`).join('');
      return `<p><strong>${nx.phases.length}</strong> phases and <strong>${nx.done} / ${nx.total}</strong> checked incremental items (${nx.open} open) parsed live from <code>docs/roadmap/NXLLM-ROADMAP.md</code>.</p>\n` +
        `${bar}` +
        `<div class="table-wrap"><table class="fields"><thead><tr><th>Phase</th><th>Focus</th><th>Checklist</th><th>Exit Gate</th></tr></thead><tbody>${phaseRows}</tbody></table></div>\n` +
        `<details class="fold"><summary>All ${nx.total} checklist items in <code>docs/roadmap/NXLLM-ROADMAP.md</code> (${nx.done} checked, ${nx.open} open)</summary><div class="fold-body">` +
        `<div class="table-wrap"><table class="fields"><thead><tr><th>Phase</th><th>Status</th><th>Checklist Item</th></tr></thead><tbody>${checkRows}</tbody></table></div>` +
        `</div></details>\n`;
    },

    /** G1.1..G10.5 live verification goals & 14 root-cause defect rows from VERIFICATION-AND-DEBUG-GOALS.md. */
    'roadmap-vdg': (_i, _b, env) => {
      const vdg = ctx.roadmap.vdg;
      if (!vdg || (!vdg.goals.length && !vdg.defects.length)) {
        return '<p class="muted">No verification and debug goal entries found.</p>\n';
      }
      const linkEnv = linkEnvFor('docs/roadmap/VERIFICATION-AND-DEBUG-GOALS.md', env);
      const bar = statusBar({ verified: 0, tested: vdg.done, untested: 0, partial: 0, blocked: 0, planned: vdg.open });
      const goalRows = vdg.goals.map((g) =>
        `<tr><td><code>${esc(g.id)}</code></td><td>${esc(g.group)} · ${esc(g.groupTitle)}</td><td>${g.done ? statusBadge('tested') : statusBadge('planned')}</td><td>${snippet(g.text, linkEnv)}</td></tr>`).join('');
      const defectRows = vdg.defects.map((d) =>
        `<tr><td class="num"><strong>${d.num}</strong></td><td>${snippet(d.area, linkEnv)}</td><td>${snippet(d.defect, linkEnv)}</td><td>${snippet(d.rootCause, linkEnv)}</td><td>${snippet(d.status, linkEnv)}</td></tr>`).join('');
      return `<p><strong>${vdg.done} / ${vdg.total}</strong> verification &amp; debug goals (<code>G1.1</code>–<code>G10.5</code> across ${vdg.groups.length} waves) and <strong>${vdg.defects.length}</strong> live root-cause defects parsed from <code>docs/roadmap/VERIFICATION-AND-DEBUG-GOALS.md</code>.</p>\n` +
        `${bar}` +
        `<details class="fold" open><summary>Verification &amp; debug goals <code>G1.1</code>–<code>G10.5</code> (${vdg.done}/${vdg.total} checked)</summary><div class="fold-body">` +
        `<div class="table-wrap"><table class="fields"><thead><tr><th>Goal</th><th>Wave</th><th>Status</th><th>Verified Scope</th></tr></thead><tbody>${goalRows}</tbody></table></div>` +
        `</div></details>\n` +
        `<details class="fold" open><summary>Live Defect &amp; Stack Trace Ledger (${vdg.defects.length} root-cause entries)</summary><div class="fold-body">` +
        `<div class="table-wrap"><table class="fields"><thead><tr><th>#</th><th>Area</th><th>Defect Found</th><th>Root Cause</th><th>Status</th></tr></thead><tbody>${defectRows}</tbody></table></div>` +
        `</div></details>\n`;
    },

    /** M5 Release Validation Gate F & Gate H checkboxes from docs/RELEASE-VALIDATION.md. */
    'roadmap-m5-gates': (_i, _b, env) => {
      const m5 = ctx.roadmap.m5Gates;
      if (!m5 || !m5.items.length) return '<p class="muted">No M5 Gate F / Gate H checklist items found.</p>\n';
      const linkEnv = linkEnvFor('docs/RELEASE-VALIDATION.md', env);
      const bar = statusBar({ verified: 0, tested: m5.done, untested: 0, partial: 0, blocked: 0, planned: m5.open });
      const rows = m5.items.map((item) =>
        `<tr><td><code>${esc(item.gate)}</code></td><td>${item.done ? statusBadge('tested') : statusBadge('planned')}</td><td>${snippet(item.text, linkEnv)}</td></tr>`).join('');
      return `<p><strong>${m5.done} / ${m5.total}</strong> M5 release validation items checked across Gate F (documentation &amp; legal hygiene) and Gate H (adversarial hardening); <strong>${m5.open}</strong> items stay honestly open until tagging <code>v0.1.0</code>.</p>\n` +
        `${bar}` +
        `<div class="table-wrap"><table class="fields"><thead><tr><th>Gate</th><th>Status</th><th>Release Requirement</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    /** Task table of one feature plan with status and evidence. */
    plan(info, _b, env) {
      const p = ctx.roadmap.plans.find((x) => x.key === info.key);
      need(p, `unknown plan ${info.key}`);
      return planTable(p, ctx, env);
    },

    /** Stacked status bar for one plan (or all). */
    'status-bar': (info) => {
      const counts = info.key ? (ctx.roadmap.plans.find((x) => x.key === info.key) || {}).counts : ctx.roadmap.featureCounts;
      need(counts, `unknown plan ${info.key}`);
      return statusBar(counts);
    },

    /** Category table of the census totals. */
    census() {
      const rows = ctx.roadmap.totals.categories.map((c) => `<tr><td>${esc(c.name)}</td><td class="num">${c.total}</td><td class="num">${c.checked + c.claimsDone}</td><td class="num">${c.partial}</td><td class="num">${c.unchecked}</td><td class="num">${c.unmarked}</td><td class="num">${c.verified}</td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields status-table"><thead><tr><th>Category of source entry</th><th>Entries</th><th>Source says done</th><th>Source says partial</th><th>Source unchecked</th><th>No mark in source</th><th>Independently verified</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    /** Screenshot gallery. */
    gallery(info, _b, env) {
      const list = ctx.gallery.filter((g) => !info.group || g.group === info.group);
      need(list.length, `no screenshots in group ${info.group}`);
      return `<div class="gallery">${list.map((g) => `<figure class="shot"><a href="${escAttr(`${env.root}screenshots/${g.file}`)}"><img src="${escAttr(`${env.root}screenshots/${g.file}`)}" alt="${escAttr(g.title)}" loading="lazy" decoding="async"></a>` +
        `<figcaption><strong>${esc(g.title)}</strong> ${esc(g.caption)}</figcaption></figure>`).join('')}</div>\n`;
    },

    /** A recorded real response from the engine. */
    transcript(info) {
      const t = ctx.transcripts.get(info.id);
      need(t, `transcript ${info.id} not recorded (run tools/capture.mjs)`);
      return transcriptBlock(t);
    },

    /** Reference documents of one group. */
    'doc-list': (info, _b, env) => {
      const list = ctx.docs.filter((d) => d.group === info.group).sort((a, b) => a.label.localeCompare(b.label));
      need(list.length, `no documents in group ${info.group}`);
      return `<ul class="page-list">${list.map((d) => `<li><a href="${escAttr(relUrl(env.pageUrl, d.url))}">${esc(d.title)}</a></li>`).join('')}</ul>`;
    },

    /** Link cards to the reference groups. */
    'reference-groups': (_i, _b, env) => `<div class="cards">${REFERENCE_GROUPS.map((g) => {
      const n = ctx.docs.filter((d) => d.group === g.key).length;
      return n ? `<a class="card" href="${escAttr(relUrl(env.pageUrl, `reference/${g.key}/index.html`))}"><span class="card-kicker">${n} document${n === 1 ? '' : 's'}</span><span class="card-title">${esc(g.title)}</span><span class="card-text">${esc(g.blurb)}</span></a>` : '';
    }).join('')}</div>`,

    /** The complete environment-variable index. */
    'env-index': () => {
      const fam = new Map();
      for (const [n, e] of ctx.env) {
        const k = n.split('_').slice(0, 2).join('_');
        if (!fam.has(k)) fam.set(k, []);
        fam.get(k).push([n, e]);
      }
      let html = '';
      for (const [k, list] of fam) {
        const rows = list.map(([n, e]) => `<tr id="${escAttr(n.toLowerCase())}"><td><code>${esc(n)}</code>${e.testOnly ? '<br><span class="chip">tests only</span>' : ''}</td><td>${snippet(e.doc)}</td>` +
          `<td>${e.files.slice(0, 4).map((f) => `<a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${f.file}#L${f.line}`)}"><code>${esc(f.file.replace(/^crates\//, ''))}:${f.line}</code></a>`).join('<br>')}</td></tr>`).join('');
        html += `<h3 id="${escAttr(k.toLowerCase())}">${esc(k)}_* <span class="count">${list.length}</span></h3>` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Variable</th><th>Comment at its first use in the code</th><th>Read in</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
      }
      return html;
    },

    /** What the site publishes from the repository and what it withholds. */
    'publication-report': () => {
      const by = REFERENCE_GROUPS.map((g) => `<tr><td>${esc(g.title)}</td><td class="num">${ctx.docs.filter((d) => d.group === g.key).length}</td></tr>`).join('');
      const denied = ctx.denied.map((d) => `<tr><td><code>${esc(d.path)}</code></td><td>${esc(d.reason)}</td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Published group</th><th>Documents</th></tr></thead><tbody>${by}</tbody></table></div>` +
        `<div class="table-wrap"><table class="fields"><thead><tr><th>Kept out of the public site</th><th>Why</th></tr></thead><tbody>${denied}` +
        `<tr><td><code>docs/SECURITY-LOG.md</code>, <code>docs/reports/</code></td><td>security log and internal reports (unresolved findings and accepted risks)</td></tr>` +
        `<tr><td><code>HistoryTest/runs/</code></td><td>raw test logs; the site shows run ids, dates and verdicts only</td></tr></tbody></table></div>\n`;
    },
  };

  return (name, info, body, env) => {
    const fn = G[name];
    if (!fn) throw new Error(`gen: unknown generator "${name}"`);
    return fn(info, body, env || {});
  };
}

/** Stacked bar of status counts. Widths are set through width classes, not inline styles (CSP). */
export function statusBar(counts) {
  const total = STATUS.reduce((n, s) => n + (counts[s.key] || 0), 0) || 1;
  // An SVG carries the proportions as attributes, which the strict style-src policy allows.
  let x = 0; let rects = '';
  for (const s of STATUS) {
    const w = ((counts[s.key] || 0) / total) * 100;
    if (!w) continue;
    rects += `<rect class="bar-${s.key}" x="${x.toFixed(3)}" y="0" width="${w.toFixed(3)}" height="10"><title>${esc(s.label)}: ${counts[s.key]}</title></rect>`;
    x += w;
  }
  const legend = STATUS.filter((s) => counts[s.key]).map((s) => `<span class="bar-key"><span class="dot dot-${s.key}"></span>${counts[s.key]} ${esc(s.label)}</span>`).join('');
  return `<div class="status-bar"><svg viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label="Status of ${total} tasks">${rects}</svg><p class="bar-legend">${legend}</p></div>\n`;
}

/** Task table of a plan. */
export function planTable(p, ctx, env) {
  // Relative links in a task's status cell are relative to the plan file, so resolve them there.
  const linkEnv = env ? docResolvers({ src: p.file, url: env.pageUrl }, ctx.published, { repo: ctx.repo, repoUrl: ctx.repoUrl, screenshots: new Set(), warn: () => {} }) : null;
  const rows = p.rows.map((r) => {
    const ev = r.evidence.slice(-3).map((run) => {
      const meta = ctx.roadmap.runs.get(run);
      return `<a class="src-link run" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/tree/main/HistoryTest/runs/${run}`)}" title="${escAttr(run)}">${esc(run.slice(0, 10))} ${esc(meta ? meta.area : '')}${meta ? ` · ${esc(meta.verdict)}` : ''}</a>`;
    }).join('<br>');
    const more = r.evidence.length > 3 ? `<br><span class="muted">and ${r.evidence.length - 3} earlier</span>` : '';
    return `<tr id="${escAttr(r.id.toLowerCase())}" data-status="${escAttr(r.site)}"><td><code>${esc(r.id)}</code></td><td>${snippet(r.title)}</td>` +
      `<td>${statusBadge(r.site)}</td><td>${snippet(r.status, linkEnv)}</td><td>${ev || '<span class="muted">no archived run names this task</span>'}${more}</td></tr>`;
  }).join('');
  const doc = ctx.published.get(p.file);
  return statusBar(p.counts) +
    `<div class="table-wrap"><table class="fields tasks"><thead><tr><th>Id</th><th>Task</th><th>Status</th><th>What the plan says</th><th>Archived test runs that name it</th></tr></thead><tbody>${rows}</tbody></table></div>` +
    `<p class="src-note">Tasks and their wording come from <a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${p.file}`)}"><code>${esc(p.file)}</code></a>${doc && env ? ` (<a href="${escAttr(relUrl(env.pageUrl, doc))}">read the whole plan</a>)` : ''}.</p>\n`;
}

/** Recorded transcript as a block. */
export function transcriptBlock(t) {
  const req = t.request_body ? `<p class="live-meta">Request body</p><pre><code class="hljs">${highlight(t.request_body, 'json')}</code></pre>` : '';
  return `<div class="transcript"><p class="transcript-head"><span class="verb verb-${escAttr(t.method.toLowerCase())}">${esc(t.method)}</span> <code>${esc(t.path)}</code> ` +
    `<span class="chip chip-real">recorded from a real run</span></p>${req}` +
    `<p class="live-meta">Response: HTTP ${esc(String(t.status))} in ${esc(String(t.ms))} ms${t.model ? ` · model <code>${esc(t.model)}</code>` : ''} · recorded ${esc(t.recorded_at)} at commit <code>${esc(t.commit)}</code></p>` +
    (t.note ? `<p class="live-meta">${esc(t.note)}</p>` : '') +
    `<pre><code class="hljs">${highlight(t.body_text, t.stream ? 'plaintext' : 'json')}</code></pre></div>\n`;
}
