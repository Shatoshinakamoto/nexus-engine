/**
 * File: site/tools/lib/apipages.mjs
 * Purpose: HTML of the API reference pages (one page per service). Every route
 *          parsed from the Rust router gets an entry with its documentation
 *          comment, its request fields, its access rule, the handler location
 *          and a panel that can call the reader's own engine.
 *
 * Inputs:  the service description from lib/api.mjs, recorded transcripts.
 * Outputs: { html, toc, text } for build.mjs.
 *
 * Security controls:
 *   - CWE-79: all text from source files is escaped; doc comments are rendered
 *     by markdown-it with raw HTML off.
 *   - The management chip is computed from the server's own prefix tables, so a
 *     protected route is never shown as open (CWE-306 documentation drift).
 *   - Request templates contain placeholder values only; no token is embedded.
 *
 * Dependencies: lib/md.mjs (escaping, live panel), lib/gen.mjs (tables).
 */

import { esc, escAttr, renderLive } from './md.mjs';
import { docBlock, snippet, fieldsTable, relatedBlocks, routeAnchor, transcriptBlock } from './gen.mjs';

/** Placeholder JSON value for a Rust type, used to prefill a request body. */
function sampleValue(type) {
  const t = type.replace(/^Option<(.*)>$/, '$1').trim();
  if (/^(String|&str|PathBuf|std::path::PathBuf)$/.test(t)) return '';
  if (t === 'bool') return false;
  if (/^[ui](8|16|32|64|128|size)$/.test(t) || /^f(32|64)$/.test(t)) return 0;
  if (/^Vec</.test(t)) return [];
  return {};
}

/** Request body template: the required fields with placeholder values. */
function templateFor(route, transcripts) {
  const rec = transcripts.byRoute.get(route.key);
  if (rec && rec.request_body) return rec.request_body;
  if (route.method !== 'POST' && route.method !== 'PUT' && route.method !== 'PATCH') return null;
  if (!route.body) return '{}';
  if (!route.body.struct) return '{}';
  const obj = {};
  for (const f of route.body.struct.fields) if (!f.optional) obj[f.name] = sampleValue(f.type);
  return JSON.stringify(obj, null, 2);
}

/** First sentence of a doc comment, for the collapsed row. */
function firstSentence(text) {
  const line = String(text || '').split('\n').find((l) => l.trim()) || '';
  const cut = /^(.*?[.!?])(\s|$)/.exec(line);
  const s = (cut ? cut[1] : line).replace(/^`(GET|POST|DELETE|PUT) [^`]+`\s*(\([^)]*\))?\s*[:\-]?\s*/, '');
  return s.length > 190 ? `${s.slice(0, 187)}…` : s;
}

/**
 * Build one service page.
 * @param {object} svc  a service from extractApi
 * @param {object} ctx  { repoUrl, transcripts: {byRoute: Map, byId: Map}, learnLinks: Map(familyKey -> {url,title}), root }
 * @returns {{html:string, toc:Array, text:string}}
 */
export function apiServicePage(svc, ctx) {
  const toc = [];
  const text = [];
  const mgmtCount = svc.routes.filter((r) => r.management).length;
  let html = `<h1>${esc(svc.title)} API <span class="count">${svc.routes.length} routes</span></h1>\n` +
    `<p class="lead">${esc(svc.blurb)} It listens on <code>http://127.0.0.1:${svc.port}</code> by default. ` +
    `This page is generated from the router in <a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${svc.file}`)}"><code>${esc(svc.file)}</code></a>: ` +
    `every route below exists in the code, and the request fields are the fields of the Rust type the handler accepts.</p>\n` +
    `<div class="api-tools" data-api-tools>` +
    `<label class="api-filter"><span class="sr">Filter routes</span><input type="search" data-api-filter placeholder="Filter ${svc.routes.length} routes by path or word, for example swarm or POST /v1" autocomplete="off" spellcheck="false"></label>` +
    `<span class="api-toggles" role="group" aria-label="Access filter"><button type="button" class="btn btn-small is-on" data-api-access="all">All</button>` +
    (mgmtCount ? `<button type="button" class="btn btn-small" data-api-access="open">Open on loopback (${svc.routes.length - mgmtCount})</button><button type="button" class="btn btn-small" data-api-access="mgmt">Management (${mgmtCount})</button>` : '') +
    `</span><button type="button" class="btn btn-small" data-api-expand>Expand all</button>` +
    `<span class="api-count" data-api-count role="status" aria-live="polite"></span></div>\n`;

  for (const fam of svc.families) {
    const famId = `family-${fam.key.replace(/[^a-z0-9]+/gi, '-').replace(/^-+|-+$/g, '').toLowerCase() || 'root'}`;
    toc.push({ level: 2, id: famId, text: `${fam.title} (${fam.routes.length})` });
    const learn = ctx.learnLinks.get(fam.key);
    html += `<section class="api-family" data-api-family><h2 id="${famId}">${esc(fam.title)} <span class="count">${fam.routes.length}</span></h2>\n` +
      `<p class="api-family-meta"><code>${esc(fam.key)}</code>${learn ? ` · explained in <a href="${escAttr(ctx.root + learn.url)}">${esc(learn.title)}</a>` : ''}</p>\n`;
    for (const r of fam.routes) {
      const id = routeAnchor(r.method, r.path);
      const summary = firstSentence(r.doc || r.fallback || r.comment);
      const chips = [
        r.management ? '<span class="chip chip-warn">management</span>' : '',
        r.policy && r.policy.limit && r.policy.limit !== 'no body' ? `<span class="chip">body ≤ ${esc(r.policy.limit)}</span>` : '',
        r.policy && r.policy.streamed ? '<span class="chip">streamed upload</span>' : '',
        r.policy && r.policy.modality && r.policy.modality !== 'Control' ? `<span class="chip">${esc(r.policy.modality.toLowerCase())}</span>` : '',
      ].join('');
      const tmpl = templateFor(r, ctx.transcripts);
      const rec = ctx.transcripts.byRoute.get(r.key);
      let body = '';
      if (r.doc) body += `<div class="route-doc">${docBlock(r.doc)}</div>`;
      else if (r.fallback || r.comment) body += `<div class="route-doc"><p>${snippet(r.fallback || r.comment)}</p></div>`;
      else body += '<div class="route-doc"><p class="muted">The handler has no documentation comment yet. The request fields below are still exact.</p></div>';
      if (r.management) {
        body += '<p class="route-access"><strong>Access:</strong> management route. A request with a non-local <code>Origin</code> is refused with 403. ' +
          'When <code>NEXUS_MANAGEMENT_TOKEN</code> is set, the request must carry it as <code>Authorization: Bearer &lt;token&gt;</code> or <code>X-Nexus-Management-Token</code>, otherwise 401.</p>';
      }
      if (r.query && r.query.struct) body += `<h4>Query parameters <code>${esc(r.query.struct.name)}</code></h4>${fieldsTable(r.query.struct, ctx)}${relatedBlocks(r.query.related, ctx)}`;
      else if (r.query) body += `<h4>Query parameters</h4><p>Free-form: <code class="ty">${esc(r.query.type)}</code>.</p>`;
      if (r.body && r.body.struct) body += `<h4>Request body <code>${esc(r.body.struct.name)}</code></h4>${r.body.struct.doc ? `<p>${snippet(r.body.struct.doc)}</p>` : ''}${fieldsTable(r.body.struct, ctx)}${relatedBlocks(r.body.related, ctx)}`;
      else if (r.body) body += `<h4>Request body</h4><p>Untyped JSON (<code class="ty">${esc(r.body.type)}</code>): the handler reads the fields it needs and validates them itself. See the handler source.</p>`;
      if (rec) body += `<h4>Recorded example</h4>${transcriptBlock(rec)}`;
      body += `<h4>Try it on your own engine</h4>${renderLive({ method: r.method, target: svc.id, path: r.path, id: '', stream: false, token: r.management, body: tmpl }, null)}`;
      body += `<p class="route-src">Handler <code>${esc(r.handler.split('::').pop())}</code> in ` +
        `<a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${r.file}#L${r.fnLine}`)}"><code>${esc(r.file)}:${r.fnLine}</code></a>; ` +
        `registered at <a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${svc.file}#L${r.line}`)}"><code>${esc(svc.file.split('/').pop())}:${r.line}</code></a>.</p>`;
      html += `<details class="route" id="${id}" data-route data-method="${r.method}" data-access="${r.management ? 'mgmt' : 'open'}" data-text="${escAttr(`${r.method} ${r.path} ${summary}`.toLowerCase())}">` +
        `<summary><span class="verb verb-${r.method.toLowerCase()}">${r.method}</span><code class="route-path">${esc(r.path)}</code>` +
        `<span class="route-chips">${chips}</span><span class="route-sum">${snippet(summary)}</span></summary>` +
        `<div class="route-body">${body}</div></details>\n`;
      text.push(`${r.method} ${r.path} ${summary}`);
    }
    html += '</section>\n';
  }
  return { html, toc, text: text.join('\n') };
}
