/**
 * File: site/tools/lib/docs.mjs
 * Purpose: Decide which repository documents the public site publishes under
 *          "Reference", where each one lands, and how the links and images
 *          inside them are rewritten so they keep working on the site.
 *
 * Inputs:  the repository tree (read only).
 * Outputs: the list of published documents and, per document, the link and
 *          image resolvers that `lib/md.mjs` calls while rendering.
 *
 * Trust boundary: the documents were written for a private repository. The site
 *          is public, so this file is an ALLOW-LIST: a document is published only
 *          when a rule below names its folder or file. Everything else stays
 *          private and links to it become links to the repository on GitHub
 *          (the repository is public, so the link works for every reader).
 *
 * Security controls:
 *   - CWE-200 / CWE-532 (exposure of sensitive information): allow-list of
 *     publishable paths; an explicit deny-list for working notes that name the
 *     owner's machine or list unresolved findings; a redaction table applied to
 *     the text before rendering; `tools/check.mjs` scans the finished site again.
 *   - CWE-22 (path traversal): link targets are normalised and must stay inside
 *     the repository root; anything else is rendered as plain text.
 *   - CWE-601 / unsafe schemes: only http, https and mailto links survive;
 *     `file:` links written by local tools are mapped back to repository paths.
 *
 * The publication rules are documented entry by entry in
 * docs/files/site-publication-rules.md.
 *
 * Dependencies: Node standard library only.
 */

import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, posix } from 'node:path';

/** Reference groups in sidebar order: key -> title and one-line description. */
export const REFERENCE_GROUPS = [
  { key: 'features', title: 'Features', blurb: 'One page per feature: what it is, how it works, how it is secured, how to use it, its limits.' },
  { key: 'configuration', title: 'Configuration', blurb: 'Every configuration file and every key, with defaults, allowed values and security impact.' },
  { key: 'commands', title: 'Commands', blurb: 'Every command line tool and script: flags, environment variables, exit codes, examples.' },
  { key: 'files', title: 'Files and formats', blurb: 'File formats, schemas, allow-lists and other supporting files, entry by entry.' },
  { key: 'architecture', title: 'Architecture', blurb: 'Design documents: how the parts fit together and why.' },
  { key: 'specs', title: 'Specifications', blurb: 'Normative specifications: byte layouts, wire formats, contracts.' },
  { key: 'roadmap', title: 'Roadmap and plans', blurb: 'The master roadmap and every feature plan with its task table.' },
  { key: 'research', title: 'Research', blurb: 'Research notes behind the design decisions.' },
  { key: 'track2', title: 'Fourth mode and next-generation format', blurb: 'The track 2 design work: the fourth execution mode and the next model format.' },
  { key: 'qa', title: 'Real-run evidence', blurb: 'What was run on real models and real machines, and what the runs showed.' },
  { key: 'security', title: 'Security', blurb: 'Fuzzing and other security engineering notes.' },
  { key: 'user-guide', title: 'User guide', blurb: 'Task-oriented guides for people who use the desktop app.' },
  { key: 'release', title: 'Release', blurb: 'How a release is cut and checked.' },
  { key: 'project', title: 'Project', blurb: 'Readme, project definition, changelog, credits, contribution and security policy.' },
];

/**
 * Folders below docs/ whose Markdown files are published (allow-list).
 * SECURITY: a folder that is not listed here is never published (CWE-200).
 */
const PUBLISHED_DOC_DIRS = ['features', 'configuration', 'commands', 'files', 'architecture', 'specs', 'roadmap',
  'research', 'track2', 'qa', 'security', 'user-guide', 'release'];

/**
 * Paths that stay private even though their folder is published.
 * Each entry: [path prefix, reason]. Documented in docs/files/site-publication-rules.md.
 */
const DENY = [
  ['docs/roadmap/universal-nxm/review/', 'internal review working papers with unresolved findings'],
  ['docs/qa/real-run-test-plan.md', 'names the owner\'s test machine'],
  ['docs/qa/real-run/bug-ledger.md', 'open defect ledger (unresolved findings)'],
  ['docs/qa/mock-audit-2026-11-29.md', 'internal audit working paper'],
  ['docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md', '9.5 MB generated catalogue; the site links to it instead'],
];

/** Top-level documents published under "Project": repo path -> [slug, sidebar title]. */
const PROJECT_DOCS = {
  'README.md': ['readme', 'Repository readme'],
  'PROJECT.md': ['project-definition', 'Project definition and contracts'],
  'docs/README.md': ['documentation-index', 'Documentation index'],
  'docs/CHANGELOG.md': ['changelog', 'Changelog'],
  'docs/ROADMAP_STATUS.md': ['roadmap-status', 'Roadmap status'],
  'docs/COVERAGE.md': ['coverage', 'Coverage matrix'],
  'docs/MCP-GATEWAY.md': ['mcp-gateway', 'MCP gateway'],
  'docs/RELEASE-VALIDATION.md': ['release-validation', 'Release validation'],
  'CREDITS.md': ['credits', 'Credits'],
  'CONTRIBUTING.md': ['contributing', 'Contributing'],
  'SECURITY.md': ['security-policy', 'Security policy'],
  'CODE_OF_CONDUCT.md': ['code-of-conduct', 'Code of conduct'],
  'RELEASE_CHECKLIST.md': ['release-checklist', 'Release checklist'],
  'TEST_INFRA.md': ['test-infrastructure', 'End-to-end test infrastructure'],
  'HistoryTest/README.md': ['test-history-archive', 'Test history archive rules'],
  'third_party/README.md': ['third-party', 'Third-party code'],
};

/**
 * Text replacements applied to a document before it is rendered.
 * SECURITY: removes identifiers that are useless to a reader but personal to the
 * owner (CWE-200). Each entry: [pattern, replacement, reason].
 */
const REDACTIONS = [
  [/submission `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`/g, 'a submission (id kept in the repository)', 'vendor support ticket id'],
  [/file:\/\/\/home\/[a-z0-9_-]+\/[A-Za-z0-9_-]+\/nexus-engine\//g, '/', 'local tool path with a user name'],
  [/\/home\/antigravity\b/g, '/home/user', 'local tool user name in example paths'],
];

/** Apply the redaction table. */
export function redact(text) {
  let out = text;
  for (const [re, to] of REDACTIONS) out = out.replace(re, to);
  return out;
}

/** URL-safe lower-case slug for a file or folder name. */
function slug(name) {
  return name.toLowerCase().replace(/\.md$/, '').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'page';
}

/** Recursively list `.md` files below a repo-relative folder. */
function walk(repo, dir, out) {
  const abs = join(repo, dir);
  if (!existsSync(abs)) return out;
  for (const name of readdirSync(abs).sort()) {
    const rel = posix.join(dir, name);
    const st = statSync(join(repo, rel));
    if (st.isDirectory()) walk(repo, rel, out);
    else if (name.endsWith('.md')) out.push(rel);
  }
  return out;
}

/** First `# heading` of a Markdown text (outside fenced code), or ''. */
function firstHeading(text) {
  let fenced = false;
  for (const line of text.split('\n')) {
    if (/^\s*(```|~~~)/.test(line)) { fenced = !fenced; continue; }
    if (fenced) continue;
    const m = /^#\s+(.+?)\s*#*\s*$/.exec(line);
    if (m) return m[1].replace(/[`*_]/g, '').replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').trim();
  }
  return '';
}

/** Short sidebar label from a long document title. */
function shortTitle(title) {
  // "Feature Specification: X (`crates/x`)" -> "X": the generic lead-in and the trailing code reference say nothing in a list.
  let t = title.replace(/^(feature (specification|documentation)|command|configuration|specification|design|plan)\s*:\s*/i, '');
  t = t.replace(/\s*\((?:[A-Z]{2,5}-[^)]*|crates\/[^)]*|packages\/[^)]*|benchmarks\/[^)]*|F-\d+[^)]*|deprecated\/[^)]*)\)\s*$/i, '').replace(/\s+[—–-]\s+F-\d+.*$/, '').trim();
  if (t.length > 58) {
    const cut = t.split(/:\s| — | – /)[0].trim();
    if (cut.length >= 10) t = cut;
  }
  return t.length > 66 ? `${t.slice(0, 63)}…` : t;
}

/**
 * The published documents.
 * @param {string} repo absolute repository root
 * @returns {Array<{src:string,url:string,group:string,sub:string,title:string,label:string,text:string}>}
 */
export function collectDocs(repo) {
  const out = [];
  const denied = (p) => DENY.some(([prefix]) => p === prefix || p.startsWith(prefix));
  for (const dir of PUBLISHED_DOC_DIRS) {
    for (const src of walk(repo, posix.join('docs', dir), [])) {
      if (denied(src)) continue;
      const parts = src.split('/').slice(2);                       // below docs/<dir>/
      const file = parts.pop();
      const sub = parts.map(slug).join('/');
      const url = posix.join('reference', dir, sub, `${slug(file)}.html`);
      out.push({ src, url, group: dir, sub });
    }
  }
  for (const [src, [name, label]] of Object.entries(PROJECT_DOCS)) {
    if (existsSync(join(repo, src))) out.push({ src, url: `reference/project/${name}.html`, group: 'project', sub: '', label });
  }
  const seen = new Map();
  for (const d of out) {
    if (seen.has(d.url)) throw new Error(`docs.mjs: two documents map to ${d.url}: ${seen.get(d.url)} and ${d.src}`);
    seen.set(d.url, d.src);
    d.text = redact(readFileSync(join(repo, d.src), 'utf8').replace(/\r\n/g, '\n'));
    d.title = firstHeading(d.text) || d.label || d.src.split('/').pop().replace(/\.md$/, '');
    d.label = d.label || shortTitle(d.title);
  }
  return out;
}

/** The reasons documents are withheld, for the publication report on the site. */
export function deniedList() {
  return DENY.map(([path, reason]) => ({ path, reason }));
}

/** Relative URL from one site page to another (both site-root relative, forward slashes). */
export function relUrl(fromUrl, toUrl) {
  const from = fromUrl.split('/').slice(0, -1);
  const to = toUrl.split('/');
  let i = 0;
  while (i < from.length && i < to.length - 1 && from[i] === to[i]) i += 1;
  return '../'.repeat(from.length - i) + to.slice(i).join('/');
}

/**
 * Link and image resolvers for one repository document.
 * @param {object} doc         entry from collectDocs
 * @param {Map<string,string>} published  repo path -> site URL
 * @param {object} ctx         { repo, repoUrl, screenshots:Set<string>, warn:(msg)=>void }
 */
export function docResolvers(doc, published, ctx) {
  const dir = posix.dirname(doc.src);
  const root = '../'.repeat(doc.url.split('/').length - 1);

  /** Normalised repo path for a relative target, or null when it leaves the repository (CWE-22). */
  const toRepoPath = (target) => {
    const p = target.startsWith('/') ? posix.normalize(target.slice(1)) : posix.normalize(posix.join(dir, target));
    if (p.startsWith('..') || p.startsWith('/')) return null;
    return p.replace(/\/$/, '');
  };

  const resolveLink = (href) => {
    if (!href) return { href: '#' };
    if (href.startsWith('#')) return { href };
    if (/^(https?:|mailto:)/i.test(href)) return { href, external: true };
    // SECURITY: any other scheme (javascript:, data:, file:, vbscript:) is not followed (CWE-79, CWE-601).
    if (/^[a-z][a-z0-9+.-]*:/i.test(href)) return { href: '#' };
    let target = href; let frag = '';
    const hash = target.indexOf('#');
    if (hash !== -1) { frag = target.slice(hash); target = target.slice(0, hash); }
    const q = target.indexOf('?');
    if (q !== -1) target = target.slice(0, q);
    let decoded = target;
    try { decoded = decodeURIComponent(target); } catch { /* keep as written */ }
    const p = toRepoPath(decoded);
    if (p === null) return { href: '#' };
    if (published.has(p)) return { href: relUrl(doc.url, published.get(p)) + frag };
    const abs = join(ctx.repo, p);
    if (!existsSync(abs)) {
      ctx.warn(`${doc.src}: link target not found: ${href}`);
      return { href: `${ctx.repoUrl}/blob/main/${encodeURI(p)}${frag}`, external: true, source: true };
    }
    const kind = statSync(abs).isDirectory() ? 'tree' : 'blob';
    return { href: `${ctx.repoUrl}/${kind}/main/${encodeURI(p)}${frag}`, external: true, source: true };
  };

  const resolveImage = (src) => {
    if (/^https?:/i.test(src)) return null;                  // the site loads no third-party images (CSP img-src 'self')
    const base = posix.basename(src.split('?')[0]);
    if (ctx.screenshots.has(base)) return `${root}screenshots/${base}`;
    ctx.warn(`${doc.src}: image not published: ${src}`);
    return null;
  };

  return { resolveLink, resolveImage, root };
}
