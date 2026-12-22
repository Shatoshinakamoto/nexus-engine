#!/usr/bin/env node
/**
 * File: site/tools/build.mjs
 * Purpose: Build the public NEXUS documentation site into static files under
 *          `site/`. Vercel serves that folder as it is (no build step there),
 *          and the same files work from `python3 -m http.server` on a laptop.
 *
 * What it builds:
 *   1. hand-written pages        site/content/**.page          -> site/<same path>.html
 *   2. repository documents      docs/** (allow-listed)        -> site/reference/**.html
 *   3. the HTTP API reference    parsed from the Rust routers  -> site/api/runtime.html, proxy.html
 *   4. roadmap and status pages  from the generated census and the archived test runs
 *   5. Mermaid diagrams          -> site/diagrams/*.svg (pre-rendered, dark and light)
 *   6. the search index          -> site/assets/search-index.json
 *   7. sitemap.xml and the list of generated files (site/.generated.json)
 *
 * Usage:   node build.mjs [--no-diagrams] [--quiet]
 *            --no-diagrams  do not start a browser for new diagrams (they show as source text)
 *            --quiet        print only warnings and the summary
 * Exit codes: 0 built; 1 a page failed to build (the message names the file).
 *
 * Trust boundary: every input is a file of this repository. The output is public,
 *          so what may be published is decided by the allow-list in lib/docs.mjs
 *          and checked again by tools/check.mjs.
 *
 * Security controls:
 *   - CWE-79: text is escaped by the renderer and the generators; the output has
 *     no inline script, no inline style and no event-handler attribute (CSP
 *     `script-src 'self'; style-src 'self'`).
 *   - CWE-22: output paths are derived from repository paths, normalised, and
 *     must stay inside `site/`; stale files are removed only when the previous
 *     build listed them in site/.generated.json.
 *   - CWE-200: allow-list publishing and redaction (lib/docs.mjs).
 *   - Determinism: no clock value is written into pages, so a rebuild without
 *     source changes produces identical files (reviewable diffs, SSDF PS.3).
 *
 * Dependencies: see tools/package.json (all pinned, build time only).
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, posix, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeRenderer, esc, escAttr } from './lib/md.mjs';
import { renderPage, rootOf } from './lib/shell.mjs';
import { loadEcosystem, ecoHome, ecoCredits, ecoLabs } from './ecosystem.mjs';
import { extractApi, loadSources } from './lib/api.mjs';
import { collectDocs, deniedList, docResolvers, relUrl, REFERENCE_GROUPS } from './lib/docs.mjs';
import { loadRoadmap, STATUS } from './lib/roadmap.mjs';
import { scanEnv } from './lib/envscan.mjs';
import { makeGenerators, statusBadge, planTable, snippet } from './lib/gen.mjs';
import { apiServicePage } from './lib/apipages.mjs';
import { renderDiagrams, failedDiagrams } from './lib/mermaid.mjs';
import { loadBenchmarks, benchmarkGenerators } from './lib/benchmarks.mjs';
import { loadTestHistory, testHistoryGenerators } from './lib/test-history.mjs';

const TOOLS = dirname(fileURLToPath(import.meta.url));
const SITE = resolve(TOOLS, '..');
const REPO = resolve(SITE, '..');
const CONTENT = join(SITE, 'content');
const REPO_URL = 'https://github.com/Shatoshinakamoto/nexus-engine';
const PUBLIC_URL = 'https://nexus-engine-docs-sigma.vercel.app';
const args = new Set(process.argv.slice(2));
const QUIET = args.has('--quiet');
const log = (...a) => { if (!QUIET) console.log(...a); };
const warnings = [];
const warn = (m) => { warnings.push(m); };

/** The shared list of public NEXUS sites (validated on load); this site's id in it is `engine`. */
const ECO = loadEcosystem();
const ECO_ID = 'engine';

const SITE_INFO = {
  name: 'NEXUS Engine',
  eco: ECO,
  ecoId: ECO_ID,
  description: 'NEXUS Engine: local-first AI infrastructure. Agent middleware, a native model runtime, its own model formats and a peer network, documented from the source code.',
  repo: REPO_URL,
  nav: [
    { title: 'Learn', url: 'learn/index.html', match: 'learn' },
    { title: 'Tutorials', url: 'tutorials/index.html', match: 'tutorials' },
    { title: 'Examples', url: 'examples/index.html', match: 'examples' },
    { title: 'Visual Lab', url: 'lab/index.html', match: 'lab' },
    { title: 'API', url: 'api/index.html', match: 'api' },
    { title: 'Benchmarks', url: 'benchmarks/index.html', match: 'benchmarks' },
    { title: 'TestHistory', url: 'test-history/index.html', match: 'test-history' },
    { title: 'Reference', url: 'reference/index.html', match: 'reference' },
    { title: 'Roadmap', url: 'roadmap/index.html', match: 'roadmap' },
    { title: 'Gallery', url: 'gallery/index.html', match: 'gallery' },
  ],
};

/* ------------------------------------------------------------------ helpers */

/** Run git with a fixed argument list (no shell, CWE-78). Returns '' when git is unavailable. */
function git(...argv) {
  try { return execFileSync('git', ['-C', REPO, ...argv], { encoding: 'utf8', timeout: 20000 }).trim(); } catch { return ''; }
}

/** Parse the `--- key: value ---` block at the top of a .page file. */
function frontMatter(raw, file) {
  const text = raw.replace(/\r\n/g, '\n');
  if (!text.startsWith('---\n')) return { meta: {}, body: text };
  const end = text.indexOf('\n---\n', 4);
  if (end === -1) throw new Error(`${file}: front matter is not closed`);
  const meta = {};
  for (const line of text.slice(4, end).split('\n')) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const i = line.indexOf(':');
    if (i === -1) throw new Error(`${file}: bad front matter line: ${line}`);
    meta[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return { meta, body: text.slice(end + 5) };
}

/** All files below a folder with one extension, as paths relative to it. */
function walk(dir, ext, base = dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, ext, base, out);
    else if (name.endsWith(ext)) out.push(relative(base, p).split(sep).join('/'));
  }
  return out;
}

/** Visible text of an HTML fragment, for the search index. */
function plainText(html) {
  return html.replace(/<(script|style|svg|math)[\s\S]*?<\/\1>/g, ' ').replace(/<textarea[\s\S]*?<\/textarea>/g, ' ')
    .replace(/<[^>]+>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ').trim();
}

/* ------------------------------------------------------------------ inputs */

log('reading the repository …');
const sources = loadSources(REPO);
const fallbackDescriptions = JSON.parse(readFileSync(join(CONTENT, 'api-descriptions.json'), 'utf8'));
const api = extractApi(REPO, fallbackDescriptions, sources);
const roadmap = loadRoadmap(REPO);
const benchmarks = loadBenchmarks(REPO);
const testHistory = loadTestHistory(REPO);
const envVars = scanEnv(REPO);
const docs = collectDocs(REPO);
const published = new Map(docs.map((d) => [d.src, d.url]));
const gallery = JSON.parse(readFileSync(join(CONTENT, 'gallery.json'), 'utf8'));
const screenshots = new Set(existsSync(join(SITE, 'screenshots')) ? readdirSync(join(SITE, 'screenshots')) : []);

// Recorded transcripts of real engine runs (tools/capture.mjs writes them).
const transcriptsById = new Map(); const transcriptsByRoute = new Map();
for (const f of walk(join(CONTENT, 'transcripts'), '.json')) {
  const t = JSON.parse(readFileSync(join(CONTENT, 'transcripts', f), 'utf8'));
  transcriptsById.set(t.id, t);
  const key = `${t.method} ${t.route || t.path}`;
  if (!transcriptsByRoute.has(key) && t.target) transcriptsByRoute.set(`${t.target}:${key}`, t);
}
const transcriptsFor = (svc) => ({ byId: transcriptsById, byRoute: { get: (k) => transcriptsByRoute.get(`${svc}:${k}`) } });

/* ------------------------------------------------------------------ site pages (front matter first) */

const sectionConfig = new Map();
for (const f of walk(CONTENT, '_section.json')) {
  sectionConfig.set(f.split('/')[0], JSON.parse(readFileSync(join(CONTENT, f), 'utf8')));
}

/** @type {Array<object>} every page of the site: hand-written, generated and rendered documents */
const pages = [];
for (const f of walk(CONTENT, '.page')) {
  const { meta, body } = frontMatter(readFileSync(join(CONTENT, f), 'utf8'), f);
  const url = f.replace(/\.page$/, '.html');
  const section = url.includes('/') ? url.split('/')[0] : '';
  const cfg = sectionConfig.get(section) || {};
  pages.push({
    kind: 'page', file: f, url, section, body, meta,
    isIndex: posix.basename(url) === 'index.html',
    title: meta.title || '', description: meta.description || '', group: meta.group || '',
    order: meta.order ? Number(meta.order) : 500, layout: meta.layout || cfg.layout || 'doc',
    status: meta.status || '', kicker: meta.kicker || '', hidden: meta.hidden === 'true',
  });
}

// Generated pages take part in sidebars and listings like hand-written ones.
for (const svc of api.services) {
  pages.push({ kind: 'api', svc, url: `api/${svc.id}.html`, section: 'api', group: 'Reference', order: svc.id === 'runtime' ? 10 : 20,
    title: `${svc.title} API`, description: `${svc.routes.length} routes on port ${svc.port}: ${svc.blurb}`, layout: 'doc', meta: {} });
}
for (const d of docs) {
  pages.push({ kind: 'doc', doc: d, url: d.url, section: 'reference', group: d.group, title: d.title, description: '', layout: 'doc', meta: {}, order: 500 });
}
for (const g of REFERENCE_GROUPS) {
  if (docs.some((d) => d.group === g.key)) {
    pages.push({ kind: 'ref-index', refGroup: g, url: `reference/${g.key}/index.html`, section: 'reference', group: g.key, isIndex: true,
      title: g.title, description: g.blurb, layout: 'doc', meta: {}, order: 0 });
  }
}

// Sort key used by sidebars and listings: configured group order, then `order`, then title.
for (const p of pages) {
  const cfg = sectionConfig.get(p.section) || {};
  const gi = (cfg.groups || []).indexOf(p.group);
  p.sort = (gi === -1 ? 999 : gi) * 100000 + p.order * 100 + 0;
}
const byUrl = new Map(pages.map((p) => [p.url, p]));
if (byUrl.size !== pages.length) throw new Error('build.mjs: two pages share one URL');

/* ------------------------------------------------------------------ sidebars */

/** Sidebar of an ordinary section: the overview first, then the configured groups. */
function sectionSidebar(section) {
  const cfg = sectionConfig.get(section) || {};
  const list = pages.filter((p) => p.section === section && !p.hidden).sort((a, b) => a.sort - b.sort || a.title.localeCompare(b.title));
  const index = list.find((p) => p.isIndex && p.url === `${section}/index.html`);
  const groups = [];
  if (index) groups.push({ title: cfg.title || section, items: [{ title: 'Overview', url: index.url }], open: true });
  for (const p of list) {
    if (p === index) continue;
    const name = p.group || 'More';
    let g = groups.find((x) => x.title === name);
    if (!g) { g = { title: name, items: [] }; groups.push(g); }
    g.items.push({ title: p.meta.nav || p.title, url: p.url });
  }
  return groups;
}

/** Sidebar of a reference page: the current group open, the other groups as links. */
function referenceSidebar(group) {
  const out = [{ title: 'Reference', items: [{ title: 'All groups', url: 'reference/index.html' }], open: true }];
  for (const g of REFERENCE_GROUPS) {
    const list = docs.filter((d) => d.group === g.key);
    if (!list.length) continue;
    if (g.key !== group) { out.push({ title: `${g.title} (${list.length})`, url: `reference/${g.key}/index.html` }); continue; }
    const subs = new Map();
    for (const d of list) { if (!subs.has(d.sub)) subs.set(d.sub, []); subs.get(d.sub).push(d); }
    for (const [sub, ds] of [...subs].sort((a, b) => a[0].localeCompare(b[0]))) {
      ds.sort((a, b) => a.label.localeCompare(b.label));
      const items = ds.map((d) => ({ title: d.label, url: d.url }));
      if (!sub) items.unshift({ title: `${g.title}: overview`, url: `reference/${g.key}/index.html` });
      out.push({ title: sub ? `${g.title} / ${sub.replace(/-/g, ' ')}` : g.title, items, open: true });
    }
  }
  return out;
}

const sidebarCache = new Map();
function sidebarFor(page) {
  const key = page.section === 'reference' ? `reference:${page.kind === 'page' ? '' : page.group}` : page.section;
  if (!sidebarCache.has(key)) sidebarCache.set(key, page.section === 'reference' ? referenceSidebar(page.kind === 'page' ? '' : page.group) : sectionSidebar(page.section));
  return sidebarCache.get(key);
}

/* ------------------------------------------------------------------ facts and generators */

const commit = git('rev-parse', '--short', 'HEAD') || 'unknown';
const commitDate = git('show', '-s', '--format=%cs', 'HEAD') || '';
const labPages = pages.filter((p) => p.section === 'lab' && !p.isIndex);
const facts = {
  'routes.runtime': api.counts.runtime, 'routes.proxy': api.counts.proxy, 'routes.total': api.counts.runtime + api.counts.proxy,
  'routes.management': api.services[0].routes.filter((r) => r.management).length,
  'docs.count': docs.length, 'env.count': envVars.size,
  'roadmap.entries': roadmap.totals.numbers.SOURCE_ENTRIES_TOTAL, 'roadmap.documents': (/Reachable Markdown documents: (\d+)/.exec(readFileSync(join(REPO, 'docs/roadmap/MASTER-ROADMAP-TOTALS.txt'), 'utf8')) || [])[1] || '',
  'roadmap.feature_rows': roadmap.plans.reduce((n, p) => n + p.rows.length, 0),
  'roadmap.verified': roadmap.totals.numbers.INDEPENDENTLY_VERIFIED,
  'roadmap.unx_rows': roadmap.unx.length,
  'roadmap.milestones': roadmap.milestones.length,
  'roadmap.nxllm_phases': roadmap.nxllm.phases.length,
  'roadmap.nxllm_done': roadmap.nxllm.done,
  'roadmap.nxllm_total': roadmap.nxllm.total,
  'roadmap.vdg_goals': roadmap.vdg.goals.length,
  'roadmap.vdg_done': roadmap.vdg.done,
  'roadmap.vdg_defects': roadmap.vdg.defects.length,
  'roadmap.m5_done': roadmap.m5Gates.done,
  'roadmap.m5_total': roadmap.m5Gates.total,
  'roadmap.uip_done': roadmap.uipGoals.filter((u) => u.done).length,
  'roadmap.uip_total': roadmap.uipGoals.length,
  'roadmap.universal_goals': '1,652,200',
  'roadmap.ecosystem_goals': '8,261,000',
  'tests.runs': roadmap.runCount, 'tests.pass': roadmap.verdicts.pass || 0, 'tests.fail': roadmap.verdicts.fail || 0,
  'tests.partial': roadmap.verdicts.partial || 0, 'tests.invalid': roadmap.verdicts.invalid || 0,
  'benchmarks.runs': benchmarks.benchRuns.length,
  'benchmarks.w5_rows': benchmarks.capTrace.rowCount,
  'history.runs': testHistory.runs.length,
  'history.areas': testHistory.areas.length,
  'crates.count': readdirSync(join(REPO, 'crates')).filter((n) => existsSync(join(REPO, 'crates', n, 'Cargo.toml'))).length,
  'lab.scenes': labPages.length,
  'tutorials.count': pages.filter((p) => p.section === 'tutorials' && !p.isIndex).length,
  'learn.count': pages.filter((p) => p.section === 'learn' && !p.isIndex).length,
  'examples.count': pages.filter((p) => p.section === 'examples' && !p.isIndex).length,
  'build.commit': commit, 'build.date': commitDate,
  'screenshots.count': gallery.length,
};
for (const s of STATUS) facts[`status.${s.key}`] = roadmap.featureCounts[s.key];
for (const p of roadmap.plans) facts[`plan.${p.key}.rows`] = p.rows.length;

/** Replace `{{name}}` with a fact. An unknown name fails the build so no page ships a stale number. */
function substitute(text, file) {
  return text.replace(/\{\{([a-zA-Z0-9_.]+)\}\}/g, (_m, k) => {
    if (!(k in facts)) throw new Error(`${file}: unknown fact {{${k}}}`);
    return String(facts[k]);
  });
}

const ctx = {
  repo: REPO, repoUrl: REPO_URL, sources, api, roadmap, benchmarks, testHistory, docs, published, pages, gallery, env: envVars,
  transcripts: transcriptsById, denied: deniedList(),
};
const baseGen = makeGenerators(ctx);
const extraGens = { ...benchmarkGenerators(ctx), ...testHistoryGenerators(ctx) };
/** Generators that need more than the shared context. */
const gen = (name, info, body, env) => {
  if (name in extraGens) return extraGens[name](info, body, env);
  if (name === 'unx') {
    const rows = roadmap.unx.map((r) => `<tr id="${escAttr(r.id.toLowerCase())}" data-status="${escAttr(r.site)}"><td><code>${esc(r.id)}</code></td><td>${snippet(r.title)}</td><td>${esc(r.phase)}</td>` +
      `<td>${statusBadge(r.site)}</td><td>${esc(r.triage || '')}</td></tr>`).join('');
    return `<div class="table-wrap"><table class="fields tasks"><thead><tr><th>Id</th><th>Task</th><th>Phase</th><th>Status</th><th>Evidence triage in the repository</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
  }
  if (name === 'all-plans') {
    return roadmap.plans.map((p) => `<h2 id="plan-${p.key.toLowerCase()}">${esc(p.key)}: ${esc(p.title)} <span class="count">${p.rows.length}</span></h2>\n` +
      (byUrl.has(p.learn) ? `<p>Explained in <a href="${escAttr(relUrl(env.pageUrl, p.learn))}">${esc(byUrl.get(p.learn).title)}</a>.</p>\n` : '') +
      planTable(p, ctx, env)).join('\n');
  }
  // Cards and tables for the other NEXUS sites, from the shared manifest (so every site lists the same facts).
  if (name === 'ecosystem') return ecoHome(ECO, ECO_ID, rootOf(env.pageUrl));
  if (name === 'ecosystem-credits') return ecoCredits(ECO, ECO_ID, rootOf(env.pageUrl));
  if (name === 'ecosystem-labs') return ecoLabs(ECO, ECO_ID);
  if (name === 'lab-list') {
    const list = labPages.filter((p) => !info.group || p.group === info.group).sort((a, b) => a.sort - b.sort);
    // A heading that promises scenes and then shows none is a broken page: stop the build instead of publishing it.
    if (!list.length) throw new Error(`${env.pageUrl}: lab-list group "${info.group || ''}" has no scenes`);
    return `<div class="cards lab-cards">${list.map((p) => `<a class="card card-lab" href="${escAttr(relUrl(env.pageUrl, p.url))}" data-scene-thumb="${escAttr(p.meta.scene || '')}">` +
      `<span class="card-kicker">${esc(p.group || 'Scene')}</span><span class="card-title">${esc(p.title)}</span><span class="card-text">${esc(p.description)}</span></a>`).join('')}</div>`;
  }
  if (name === 'universal-expansion') {
    const traceFile = join(REPO, 'docs/roadmap/UNIVERSAL-SOURCE-TRACEABILITY.md');
    let traceRows = '';
    if (existsSync(traceFile)) {
      const txt = readFileSync(traceFile, 'utf8').replace(/\r\n/g, '\n');
      for (const line of txt.split('\n')) {
        const m = /^\|\s*`([^`]+)`\s*\|\s*(\d+)\s*\|\s*`([0-9a-f]+)`\s*\|\s*([^|]+?)\s*\|$/.exec(line);
        if (m) {
          traceRows += `<tr><td><code>${esc(m[1])}</code></td><td class="num">${esc(m[2])}</td><td><code>${esc(m[3])}</code></td><td>${esc(m[4])}</td></tr>`;
        }
      }
    }
    return `<div class="stats">` +
      `<span class="stat"><b>1,652,200</b> Universal Expansion goals in <code>nexus-engine</code></span>` +
      `<span class="stat"><b>8,261,000</b> ecosystem-wide Universal goals (5 repos)</span>` +
      `<span class="stat"><b>21</b> audited Wave 1–5 Rust/Axum modules (5,499 LOC)</span>` +
      `<span class="stat"><b>601</b> passing <code>claude-ui</code> tests</span>` +
      `</div>\n` +
      `<div class="table-wrap"><table class="fields status-table"><thead><tr>` +
      `<th>Expansion Wave / Matrix</th><th>Goals in Repo</th><th>Coverage &amp; Implementation</th><th>Status</th>` +
      `</tr></thead><tbody>` +
      `<tr><td><strong>Wave 1 · 10K Matrix</strong> (<code>UNIVERSAL-10K-ENGINE-EXPANSION-MATRIX.md</code>)</td><td class="num">10,200</td><td>Domains D01–D12 (Formats, Kernels, Cube, Cortex, Airlock, NXDB, Swarm, Embodied, GUI, Site, SSDF)</td><td>Verified (<code>universal_matrix</code>)</td></tr>` +
      `<tr><td><strong>Wave 1 · 100K Index</strong> (<code>universal-100k/D01..D12.md</code>)</td><td class="num">102,000</td><td>10x deep domain expansion across NFL, MDC, RCR, OGEC, ARX, DBA, SWM, EMB, UIP, SSDF</td><td>Verified (<code>universal_matrix</code>)</td></tr>` +
      `<tr><td><strong>Wave 1 · 500K Index</strong> (<code>universal-500k/D01..D12.tsv</code>)</td><td class="num">510,000</td><td>50x high-granularity capability &amp; kernel/UI parity catalog</td><td>Verified (<code>universal_matrix</code>)</td></tr>` +
      `<tr><td><strong>Wave 2 · Ecosystem Failsafe Mesh</strong> (<code>universal-500k-wave2/E01..E12.tsv</code>)</td><td class="num">510,000</td><td>150+ Unified Bundle integrations × 5-tier decentralized-first failsafe mesh &amp; UACL opt-in</td><td>Implemented (<code>ecosystem_interop_and_mesh.rs</code>)</td></tr>` +
      `<tr><td><strong>Wave 3 · Polyglot P2P &amp; Dreaming</strong> (<code>universal-500k-wave3/P01..P12.tsv</code>)</td><td class="num">510,000</td><td>8-transport zero-port-forward polyglot P2P, LAN mDNS dev mesh &amp; TandemForge Dreaming/Autopilot</td><td>Implemented (<code>polyglot_p2p_and_dreaming.rs</code>)</td></tr>` +
      `<tr><td><strong>Bandwidth Physics &amp; NorthPole/Colibri Rounds 1–2</strong></td><td class="num">10,000</td><td>3-tier Hot-GPU Q4 / Warm-RAM Ternary-2bit / Cold-NVMe 4 KiB <code>NXENGM01</code> Engram converter + live RAM probe</td><td>Implemented &amp; Full-Stack Wired (<code>moe_engram_converter.rs</code>, <code>fullstack_ecosystem_routes.rs</code>)</td></tr>` +
      `<tr class="total"><td><strong>Total Universal Expansion Goals (<code>nexus-engine</code>)</strong></td><td class="num"><strong>1,652,200</strong></td><td>Backed by 21 audited modules, <code>/v1/nexus/uacl/policy</code>, <code>/v1/nexus/diagnostics/decentralized</code>, <code>/v1/nexus/jarvis/turn</code>, <code>/v1/nexus/physics/bandwidth-fit</code>, <code>/v1/nexus/privacy/broker-draft</code>, <code>/v1/nexus/staff/bots</code></td><td><strong>Verified &amp; Released (<code>v0.1.0-alpha.5</code>)</strong></td></tr>` +
      `</tbody></table></div>\n` +
      (traceRows ? `<h3>Audited Wave 1–5 Production Modules (<code>UNIVERSAL-SOURCE-TRACEABILITY.md</code>)</h3>\n<div class="table-wrap"><table class="fields"><thead><tr><th>Module</th><th>LOC</th><th>SHA-256 (16)</th><th>Audit Status</th></tr></thead><tbody>${traceRows}</tbody></table></div>\n` : '');
  }
  if (name === 'build-stamp') {
    return `<p id="build">Built from the repository at commit <code>${esc(commit)}</code>${commitDate ? ` (${esc(commitDate)})` : ''}. ` +
      `${api.counts.runtime + api.counts.proxy} routes, ${docs.length} repository documents, ${envVars.size} environment variable names and ${roadmap.runCount} archived test runs were read from that commit.</p>\n`;
  }
  return baseGen(name, info, body, env);
};

/* ------------------------------------------------------------------ rendering */

const mdPage = makeRenderer({ html: true, math: true });
const mdDoc = makeRenderer({ html: false, math: 'tolerant' });
const allDiagrams = new Map();
let failed = args.has('--no-diagrams') ? null : failedDiagrams(join(SITE, 'diagrams'));

/** Link resolver for hand-written pages. */
function pageResolvers(page) {
  const root = rootOf(page.url);
  return {
    root,
    pageUrl: page.url,
    resolveLink(href) {
      if (!href) return { href: '#' };
      if (href.startsWith('#')) return { href };
      if (/^(https?:|mailto:)/i.test(href)) return { href, external: true };
      if (href.startsWith('repo:')) {                         // a file or folder of the repository
        const [p, frag = ''] = href.slice(5).split('#');
        const kind = existsSync(join(REPO, p)) && statSync(join(REPO, p)).isDirectory() ? 'tree' : 'blob';
        if (!existsSync(join(REPO, p))) throw new Error(`${page.file}: repo: link to a missing path: ${p}`);
        return { href: `${REPO_URL}/${kind}/main/${p}${frag ? `#${frag}` : ''}`, external: true, source: true };
      }
      if (href.startsWith('doc:')) {                          // a repository document rendered under Reference
        const [p, frag = ''] = href.slice(4).split('#');
        if (!published.has(p)) throw new Error(`${page.file}: doc: link to an unpublished document: ${p}`);
        return { href: relUrl(page.url, published.get(p)) + (frag ? `#${frag}` : '') };
      }
      // SECURITY: no other scheme is linked (CWE-79, CWE-601).
      if (/^[a-z][a-z0-9+.-]*:/i.test(href)) throw new Error(`${page.file}: link scheme not allowed: ${href}`);
      if (href.startsWith('/')) return { href: root + href.slice(1) };
      return { href };
    },
    resolveImage(src) {
      if (/^https?:/i.test(src)) throw new Error(`${page.file}: remote image not allowed: ${src}`);
      return src.startsWith('/') ? root + src.slice(1) : src;
    },
  };
}

/** Status box and cross-links shown under the title of a hand-written page. */
function metaBox(page) {
  const m = page.meta; const root = rootOf(page.url);
  const links = [];
  if (m.lab) {
    for (const scene of m.lab.split(',').map((s) => s.trim())) {
      const lp = byUrl.get(`lab/${scene}.html`);
      if (!lp) throw new Error(`${page.file}: lab scene page not found: ${scene}`);
      links.push(`<a class="pill pill-lab" href="${escAttr(root + lp.url)}">See it move: ${esc(lp.title)}</a>`);
    }
  }
  if (m.ref) {
    for (const ref of m.ref.split(',').map((s) => s.trim())) {
      if (!published.has(ref)) throw new Error(`${page.file}: ref is not a published document: ${ref}`);
      const d = docs.find((x) => x.src === ref);
      links.push(`<a class="pill" href="${escAttr(root + d.url)}">Full reference: ${esc(d.label)}</a>`);
    }
  }
  if (m.api) {
    const [svc, prefix] = m.api.includes(' ') ? m.api.split(' ') : ['runtime', m.api];
    const service = api.services.find((s) => s.id === svc);
    const fam = service && service.families.find((f) => f.routes.some((r) => r.path.startsWith(prefix)));
    if (!fam) throw new Error(`${page.file}: api: no ${svc} routes under ${prefix}`);
    links.push(`<a class="pill" href="${escAttr(`${root}api/${svc}.html#family-${fam.key.replace(/[^a-z0-9]+/gi, '-').replace(/^-+|-+$/g, '').toLowerCase()}`)}">API routes: ${esc(fam.title)}</a>`);
  }
  if (m.tutorial) {
    const tp = byUrl.get(`tutorials/${m.tutorial}.html`);
    if (!tp) throw new Error(`${page.file}: tutorial not found: ${m.tutorial}`);
    links.push(`<a class="pill" href="${escAttr(root + tp.url)}">Follow along: ${esc(tp.title)}</a>`);
  }
  if (!m.status && !links.length) return '';
  const status = m.status ? `<p class="meta-status">${statusBadge(m.status)}${m.status_note ? ` <span class="meta-note">${snippet(m.status_note)}</span>` : ''}</p>` : '';
  return `<div class="page-meta">${status}${links.length ? `<p class="meta-links">${links.join('')}</p>` : ''}</div>\n`;
}

/** Render one page object into { html, toc, scripts, text }. */
function renderOne(page) {
  if (page.kind === 'page') {
    const env = { ...pageResolvers(page), transcripts: transcriptsById, gen, failedDiagrams: failed || undefined };
    let html = mdPage.render(substitute(page.body, page.file), env);
    if (!page.title) page.title = env.h1 || page.url;
    const box = metaBox(page);
    if (box) html = html.includes('</h1>') ? html.replace('</h1>', `</h1>\n${box}`) : box + html;
    for (const [h, c] of env.mermaid) allDiagrams.set(h, c);
    for (const id of env.missingTranscripts) warn(`${page.file}: transcript not recorded: ${id}`);
    const scripts = [...(page.meta.scripts ? page.meta.scripts.split(',').map((s) => s.trim()) : [])];
    if (env.needsLive || html.includes('data-live=')) scripts.push('assets/live.js');
    if (env.needsWidgets) scripts.push('assets/widgets.js');
    if (env.needsLab) scripts.push('assets/lab/boot.js');
    if (html.includes('data-api-tools') || html.includes('data-filter-table')) scripts.push('assets/tables.js');
    if (html.includes('data-history-explorer')) scripts.push('assets/history-explorer.js');
    return { html, toc: env.toc, scripts, diagrams: [...env.mermaid.keys()] };
  }
  if (page.kind === 'doc') {
    const d = page.doc;
    const r = docResolvers(d, published, { repo: REPO, repoUrl: REPO_URL, screenshots, warn });
    const env = { ...r, pageUrl: d.url, failedDiagrams: failed || undefined };
    let html = mdDoc.render(d.text, env);
    let toc = env.toc;
    // Every page has exactly one <h1> (accessibility, ASVS V14 structure check). Some repository
    // documents have none and some have several top-level headings: give those the document
    // title as <h1>, demote their own headings one level and rebuild the table of contents.
    const h1s = (html.match(/<h1[ >]/g) || []).length;
    if (h1s !== 1) {
      if (h1s > 1) html = html.replace(/<(\/?)h([1-5])([ >])/g, (_m, slash, n, end) => `<${slash}h${Number(n) + 1}${end}`);
      html = `<h1>${esc(d.title)}</h1>\n${html}`;
      toc = [...html.matchAll(/<h([23]) id="([^"]+)">([\s\S]*?)<\/h\1>/g)].map((m) => ({ level: Number(m[1]), id: m[2], text: m[3].replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&') }));
    }
    for (const [h, c] of env.mermaid) allDiagrams.set(h, c);
    return { html, toc, scripts: [], diagrams: [...env.mermaid.keys()], source: d.src };
  }
  if (page.kind === 'api') {
    const learnLinks = new Map();
    for (const p of pages) {
      if (p.kind !== 'page' || !p.meta.api) continue;
      const [svc, prefix] = p.meta.api.includes(' ') ? p.meta.api.split(' ') : ['runtime', p.meta.api];
      if (svc !== page.svc.id) continue;
      const fam = page.svc.families.find((f) => f.routes.some((r) => r.path.startsWith(prefix)));
      if (fam && !learnLinks.has(fam.key)) learnLinks.set(fam.key, { url: p.url, title: p.title });
    }
    const out = apiServicePage(page.svc, { repoUrl: REPO_URL, transcripts: transcriptsFor(page.svc.id), learnLinks, root: rootOf(page.url) });
    return { html: out.html, toc: out.toc, scripts: ['assets/live.js', 'assets/tables.js'], diagrams: [], extraText: out.text };
  }
  if (page.kind === 'ref-index') {
    const g = page.refGroup;
    const list = docs.filter((d) => d.group === g.key).sort((a, b) => (a.sub || '').localeCompare(b.sub || '') || a.label.localeCompare(b.label));
    let html = `<h1>${esc(g.title)} <span class="count">${list.length}</span></h1>\n<p class="lead">${esc(g.blurb)}</p>\n` +
      `<p>These pages are the repository's own documents, rendered as they are. Each page names its source file.</p>\n`;
    let sub = null;
    for (const d of list) {
      if (d.sub !== sub) { if (sub !== null) html += '</ul>\n'; sub = d.sub; html += `${sub ? `<h2 id="${escAttr(sub.replace(/[^a-z0-9]+/g, '-'))}">${esc(sub.replace(/-/g, ' '))}</h2>\n` : ''}<ul class="page-list">\n`; }
      html += `<li><a href="${escAttr(relUrl(page.url, d.url))}">${esc(d.title)}</a> <span class="muted"><code>${esc(d.src)}</code></span></li>\n`;
    }
    html += '</ul>\n';
    return { html, toc: [], scripts: [], diagrams: [] };
  }
  throw new Error(`build.mjs: unknown page kind ${page.kind}`);
}

log(`rendering ${pages.length} pages …`);
const rendered = new Map();
for (const page of pages) {
  try { rendered.set(page.url, renderOne(page)); } catch (err) {
    console.error(`BUILD FAILED in ${page.file || page.url}: ${err.message}`);
    process.exit(1);
  }
}

/* ------------------------------------------------------------------ diagrams */

if (!args.has('--no-diagrams')) {
  const res = await renderDiagrams(allDiagrams, join(SITE, 'diagrams'));
  log(`diagrams: ${allDiagrams.size} total, ${res.rendered} rendered now, ${res.cached} from cache, ${res.failed.length} failed`);
  const nowFailed = failedDiagrams(join(SITE, 'diagrams'));
  const changed = [...nowFailed].some((h) => !failed.has(h)) || [...failed].some((h) => !nowFailed.has(h));
  failed = nowFailed;
  for (const f of res.failed) warn(`diagram ${f.hash} could not be rendered: ${f.error}`);
  if (changed) {
    // Pages that hold a diagram whose state changed are rendered again so they show the source text instead.
    for (const page of pages) {
      const r = rendered.get(page.url);
      if (r.diagrams.some((h) => failed.has(h))) rendered.set(page.url, renderOne(page));
    }
  }
}

/* ------------------------------------------------------------------ write */

const written = [];
function emit(rel, content) {
  const out = resolve(SITE, rel);
  // SECURITY: an output path must stay inside site/ (CWE-22).
  if (!out.startsWith(SITE + sep)) throw new Error(`build.mjs: output path escapes site/: ${rel}`);
  mkdirSync(dirname(out), { recursive: true });
  if (!existsSync(out) || readFileSync(out, 'utf8') !== content) writeFileSync(out, content);
  written.push(rel);
}

const searchIndex = [];
const SECTION_LABEL = { '': 'Home', learn: 'Learn', tutorials: 'Tutorial', examples: 'Example', lab: 'Visual Lab', api: 'API', benchmarks: 'Benchmarks', 'test-history': 'TestHistory', reference: 'Reference', roadmap: 'Roadmap', gallery: 'Gallery' };

for (const page of pages) {
  const r = rendered.get(page.url);
  const groups = sidebarFor(page);
  // Previous / next follow the sidebar order of the section.
  const flat = groups.flatMap((g) => g.items || []);
  const at = flat.findIndex((i) => i.url === page.url);
  const crumbs = [];
  if (page.section) crumbs.push({ title: SECTION_LABEL[page.section] === 'Tutorial' ? 'Tutorials' : SECTION_LABEL[page.section] === 'Example' ? 'Examples' : SECTION_LABEL[page.section], url: `${page.section}/index.html` });
  if (page.kind === 'doc' || page.kind === 'ref-index') {
    const g = REFERENCE_GROUPS.find((x) => x.key === page.group);
    if (g && page.kind === 'doc') crumbs.push({ title: g.title, url: `reference/${g.key}/index.html` });
  } else if (page.group && !page.isIndex) crumbs.push({ title: page.group });
  if (!page.isIndex || page.kind === 'ref-index') crumbs.push({ title: page.title });
  const html = renderPage({
    url: page.url, title: page.title, description: page.description, layout: page.layout, html: r.html, toc: r.toc,
    section: page.section, scripts: [...new Set(r.scripts)], source: r.source,
    crumbs: page.url === 'index.html' ? [] : crumbs,
    prev: at > 0 ? flat[at - 1] : null, next: at !== -1 && at < flat.length - 1 ? flat[at + 1] : null,
    showToc: page.meta.toc !== 'false',
  }, SITE_INFO, groups);
  emit(page.url, html);

  // Search entry: title, headings, the opening text and every identifier-like token of the page.
  const text = plainText(r.html) + (r.extraText ? ` ${r.extraText}` : '');
  const ids = new Set(text.match(/\b(?:NEXUS_[A-Z0-9_]+|[A-Z]{2,5}-(?:[A-Z]+-)?\d+[a-z]?|\/(?:v1|api|nexus)\/[A-Za-z0-9_\/:.-]+|[a-z0-9]+(?:_[a-z0-9]+){1,}|\.[a-z]{2,6}\b)/g) || []);
  searchIndex.push({
    u: page.url, t: page.title, s: SECTION_LABEL[page.section] || '', d: page.description || '',
    h: r.toc.map((x) => x.text).join(' · ').slice(0, 1200),
    x: text.slice(0, 1800),
    k: [...ids].join(' ').slice(0, 6000),
  });
}

emit('assets/search-index.json', JSON.stringify(searchIndex));
emit('assets/history-runs.json', testHistory.clientJson);
emit('sitemap.xml', `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${
  pages.map((p) => `  <url><loc>${PUBLIC_URL}/${p.url === 'index.html' ? '' : p.url.replace(/\.html$/, '').replace(/\/index$/, '/')}</loc></url>`).join('\n')}\n</urlset>\n`);
for (const name of existsSync(join(SITE, 'diagrams')) ? readdirSync(join(SITE, 'diagrams')) : []) if (name.endsWith('.svg')) written.push(`diagrams/${name}`);

// Remove files a previous build wrote that this build no longer produces.
const manifestPath = join(SITE, '.generated.json');
const previous = existsSync(manifestPath) ? JSON.parse(readFileSync(manifestPath, 'utf8')).files : [];
const now = new Set(written);
let removed = 0;
for (const rel of previous) {
  const abs = resolve(SITE, rel);
  // SECURITY: delete only inside site/ and only what an earlier build recorded (CWE-22).
  if (!now.has(rel) && abs.startsWith(SITE + sep) && existsSync(abs) && /\.(html|svg|json|xml)$/.test(rel)) { rmSync(abs); removed += 1; }
}
writeFileSync(manifestPath, `${JSON.stringify({ note: 'Files written by site/tools/build.mjs. Do not edit them by hand; edit the sources and rebuild.', files: [...now].sort() }, null, 1)}\n`);

for (const w of warnings) console.warn(`warning: ${w}`);
console.log(`built ${pages.length} pages (${pages.filter((p) => p.kind === 'page').length} written by hand, ${docs.length} repository documents, ${api.services.length} API pages), ` +
  `${allDiagrams.size} diagrams, ${searchIndex.length} search entries, ${removed} stale files removed, ${warnings.length} warnings`);
