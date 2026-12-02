/**
 * File: site/assets/history-explorer.js
 * Purpose: Interactive browser explorer for the complete HistoryTest archive
 *          (`assets/history-runs.json`). Supports live text search across run
 *          IDs, commits, areas, task IDs, commands, summaries, RUN.md notes
 *          and archived artifact filenames, area dropdown filtering, verdict
 *          buttons, paginated card rendering, and expandable run detail panels.
 *
 * Inputs:  same-origin JSON dataset `assets/history-runs.json` written by
 *          `site/tools/build.mjs` (already scrubbed via `scrub.mjs`).
 * Outputs: DOM cards rendered inside `[data-history-explorer]` using safe
 *          DOM methods (`createElement` + `textContent` only).
 *
 * Security controls:
 *   - CWE-79: zero `innerHTML`; every string is rendered via `textContent`.
 *   - CSP `script-src 'self'; connect-src 'self'`: fetches only same-origin
 *     `assets/history-runs.json`; zero inline styles.
 *   - CWE-400: paginated rendering (40 runs/page) keeps DOM bounded even over
 *     1,500+ archived runs.
 *
 * Dependencies: none (browser standard DOM + Fetch API).
 */

const PAGE_SIZE = 40;

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

async function initExplorer(rootEl) {
  const siteRoot = document.body.dataset.root || '';
  const repoUrl = rootEl.dataset.repoUrl || '';
  const searchInp = rootEl.querySelector('[data-h-search]');
  const areaSel = rootEl.querySelector('[data-h-area]');
  const countEl = rootEl.querySelector('[data-h-count]');
  const listEl = rootEl.querySelector('[data-h-list]');
  const pagerEl = rootEl.querySelector('[data-h-pager]');
  const verdictBtns = [...rootEl.querySelectorAll('[data-h-verdict]')];

  let data;
  try {
    const resp = await fetch(`${siteRoot}assets/history-runs.json`, { credentials: 'omit' });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    data = await resp.json();
  } catch (err) {
    countEl.textContent = 'Could not load history-runs.json.';
    console.error('[history-explorer]', err);
    return;
  }

  const runs = Array.isArray(data.runs) ? data.runs : [];
  // Precompute lowercase searchable text once for instant filtering.
  const indexed = runs.map((r) => ({
    r,
    hay: `${r.id} ${r.a} ${r.c} ${r.m} ${r.v} ${r.s} ${r.cmd || ''} ${r.note || ''} ${(r.files || []).join(' ')} ${(r.t || []).join(' ')} ${r.inv || ''}`.toLowerCase(),
  }));

  let verdict = 'all';
  let area = 'all';
  let page = 1;

  const render = () => {
    const words = (searchInp.value || '').trim().toLowerCase().split(/\s+/).filter(Boolean);
    const matches = indexed.filter(({ r, hay }) => (
      (verdict === 'all' || r.v === verdict)
      && (area === 'all' || r.a === area)
      && words.every((w) => hay.includes(w))
    ));

    const totalPages = Math.max(1, Math.ceil(matches.length / PAGE_SIZE));
    if (page > totalPages) page = totalPages;
    const start = (page - 1) * PAGE_SIZE;
    const slice = matches.slice(start, start + PAGE_SIZE);

    countEl.textContent = matches.length === runs.length
      ? `Showing ${start + 1}–${Math.min(start + slice.length, matches.length)} of ${runs.length} runs`
      : `${matches.length} matching runs (of ${runs.length})`;

    const frag = document.createDocumentFragment();
    if (!slice.length) {
      frag.append(el('p', 'muted', 'No archived test runs match the active filters.'));
    }
    for (const { r } of slice) {
      const card = el('article', 'history-card');
      const head = el('div', 'history-card-head');

      const badgeCls = r.v === 'pass' ? 'status status-verified'
        : r.v === 'fail' ? 'status status-blocked'
          : r.v === 'partial' ? 'status status-partial'
            : 'status status-untested';
      head.append(el('span', badgeCls, r.v));

      const link = document.createElement('a');
      link.className = 'src-link';
      link.rel = 'noopener noreferrer';
      // SECURITY: allow-list GitHub repo base URL only (CWE-79).
      link.href = /^https:\/\/github\.com\//.test(repoUrl)
        ? `${repoUrl}/tree/main/HistoryTest/runs/${encodeURIComponent(r.id)}`
        : '#';
      link.append(el('code', '', r.id));
      head.append(link);

      head.append(el('span', 'chip', r.a));
      if (r.c) head.append(el('code', '', r.c));
      if (r.p !== null && r.p !== undefined) {
        head.append(el('span', 'chip', `${r.p} passed${r.f ? ` · ${r.f} failed` : ''}`));
      }
      if (r.fc) head.append(el('span', 'muted', `${r.fc} archived files`));
      card.append(head);

      if (r.s) card.append(el('p', '', r.s));

      const meta = el('div', 'history-card-meta');
      if (r.d) meta.append(el('span', '', `Date: ${r.d}`));
      if (r.m) meta.append(el('span', '', `Env: ${r.m}`));
      if (r.t && r.t.length) meta.append(el('span', '', `Tasks: ${r.t.join(', ')}`));
      if (meta.childNodes.length) card.append(meta);

      // Expandable details panel rendered safely with createElement + textContent only (CWE-79, CSP).
      const det = el('details', 'fold');
      det.append(el('summary', '', 'Inspect run details & archived files'));
      const body = el('div', 'fold-body');

      const detailMeta = el('div', 'history-card-meta');
      if (r.d) detailMeta.append(el('span', '', `Date: ${r.d}`));
      if (r.m) detailMeta.append(el('span', '', `Environment: ${r.m}`));
      if (r.c) detailMeta.append(el('span', '', `Commit: ${r.c}`));
      if (r.p !== null && r.p !== undefined) {
        detailMeta.append(el('span', '', `Counts: ${r.p} passed, ${r.f ?? 0} failed`));
      }
      if (detailMeta.childNodes.length) body.append(detailMeta);

      if (r.t && r.t.length) {
        const taskRow = el('div', 'meta-links');
        taskRow.append(el('span', 'muted', 'Linked tasks:'));
        for (const tid of r.t) {
          taskRow.append(el('span', 'chip', tid));
        }
        body.append(taskRow);
      }

      if (r.inv) {
        const invBox = el('div', 'callout warn');
        invBox.append(el('p', 'callout-title', 'Invalidation reason'));
        const invBody = el('div', 'callout-body');
        invBody.append(el('p', '', r.inv));
        invBox.append(invBody);
        body.append(invBox);
      }

      if (r.note) {
        const noteP = el('p', '');
        noteP.append(el('strong', '', 'RUN.md findings: '));
        noteP.append(document.createTextNode(r.note));
        body.append(noteP);
      }

      if (r.cmd) {
        body.append(el('p', 'muted', 'Scrubbed command:'));
        const pre = el('pre', '');
        pre.append(el('code', '', r.cmd));
        body.append(pre);
      }

      const files = Array.isArray(r.files) ? r.files : [];
      if (files.length) {
        const fileRow = el('div', 'meta-links');
        fileRow.append(el('span', 'muted', `Archived files (${r.fc || files.length}):`));
        for (const fn of files) {
          fileRow.append(el('span', 'chip', fn));
        }
        if (r.fc && r.fc > files.length) {
          fileRow.append(el('span', 'muted', `+ ${r.fc - files.length} more in repository`));
        }
        body.append(fileRow);
      } else if (!r.cmd && !r.note && !r.inv) {
        body.append(el('p', 'muted', 'Metadata recorded in HistoryTest/INDEX.csv; open the repository folder link above for full snapshot contents.'));
      }

      det.append(body);
      card.append(det);
      frag.append(card);
    }
    listEl.replaceChildren(frag);

    pagerEl.replaceChildren();
    if (totalPages > 1) {
      const prev = el('button', 'btn', '◀ Previous');
      prev.type = 'button';
      prev.disabled = page <= 1;
      prev.addEventListener('click', () => { page -= 1; render(); rootEl.scrollIntoView({ block: 'start' }); });
      const next = el('button', 'btn', 'Next ▶');
      next.type = 'button';
      next.disabled = page >= totalPages;
      next.addEventListener('click', () => { page += 1; render(); rootEl.scrollIntoView({ block: 'start' }); });
      pagerEl.append(prev, el('span', 'muted', `Page ${page} of ${totalPages}`), next);
    }
  };

  searchInp.addEventListener('input', () => { page = 1; render(); });
  areaSel.addEventListener('change', () => { area = areaSel.value; page = 1; render(); });
  for (const btn of verdictBtns) {
    btn.addEventListener('click', () => {
      verdict = btn.dataset.hVerdict;
      for (const b of verdictBtns) b.classList.toggle('is-on', b === btn);
      page = 1;
      render();
    });
  }
  render();
}

for (const elRoot of document.querySelectorAll('[data-history-explorer]')) initExplorer(elRoot);
