/*
 * File: site/assets/tables.js
 * Purpose: Filtering for the long generated listings: the API reference (filter
 *          routes by text and by access rule, expand all, open the route named in
 *          the address bar) and the roadmap task tables (filter rows by status).
 * Inputs:  the page's own markup (data-route, data-status attributes).
 * Outputs: shows and hides elements. Nothing is fetched or stored.
 * Security: reads the address fragment only to look up an element by id
 *           (getElementById, no selector or HTML is built from it - CWE-79).
 */

const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];

/* ---- API reference ----------------------------------------------------------- */
const tools = document.querySelector('[data-api-tools]');
if (tools) {
  const routes = $$('[data-route]');
  const families = $$('[data-api-family]');
  const input = tools.querySelector('[data-api-filter]');
  const count = tools.querySelector('[data-api-count]');
  let access = 'all';
  const apply = () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const r of routes) {
      const ok = (access === 'all' || r.dataset.access === access) && words.every((w) => r.dataset.text.includes(w));
      r.hidden = !ok;
      if (ok) shown += 1;
    }
    for (const f of families) f.hidden = !f.querySelector('[data-route]:not([hidden])');
    count.textContent = shown === routes.length ? '' : `${shown} of ${routes.length} routes shown`;
  };
  input.addEventListener('input', apply);
  for (const b of $$('[data-api-access]', tools)) {
    b.addEventListener('click', () => {
      access = b.dataset.apiAccess;
      for (const other of $$('[data-api-access]', tools)) other.classList.toggle('is-on', other === b);
      apply();
    });
  }
  const expand = tools.querySelector('[data-api-expand]');
  expand.addEventListener('click', () => {
    const open = expand.textContent === 'Expand all';
    for (const r of routes) if (!r.hidden) r.open = open;
    expand.textContent = open ? 'Collapse all' : 'Expand all';
  });
}

/** Open the <details> that the address fragment points at (links from other pages land on a route). */
function openTarget() {
  const id = decodeURIComponent(location.hash.slice(1));
  if (!id) return;
  const el = document.getElementById(id);
  if (!el) return;
  if (el.tagName === 'DETAILS') el.open = true;
  const parent = el.closest('details');
  if (parent) parent.open = true;
  el.scrollIntoView({ block: 'start' });
}
window.addEventListener('hashchange', openTarget);
openTarget();

/* ---- status filter for task tables ---------------------------------------------- */
for (const bar of $$('[data-filter-table]')) {
  const rows = $$('tr[data-status]');
  const count = bar.querySelector('[data-filter-count]');
  const apply = (key) => {
    let shown = 0;
    for (const r of rows) { const ok = key === 'all' || r.dataset.status === key; r.hidden = !ok; if (ok) shown += 1; }
    if (count) count.textContent = key === 'all' ? '' : `${shown} of ${rows.length} tasks shown`;
    for (const b of $$('[data-filter]', bar)) b.classList.toggle('is-on', b.dataset.filter === key);
  };
  for (const b of $$('[data-filter]', bar)) b.addEventListener('click', () => apply(b.dataset.filter));
}
