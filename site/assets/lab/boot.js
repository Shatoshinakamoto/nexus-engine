/**
 * File: site/assets/lab/boot.js
 * Purpose: Start every Visual Lab scene on a page. Each `.lab-embed[data-lab-scene]`
 *          element names a scene; its module and three.js load only when the
 *          element comes near the viewport, so a page with many scenes stays light.
 *
 * Inputs:  data-lab-scene (scene id), data-lab-autoplay (optional flag).
 * Outputs: a LabPlayer per element (see core.js).
 *
 * Security controls:
 *   - The scene id is checked against an allow-list pattern and loaded from this
 *     site's own folder only, so markup can never make the page import code from
 *     another path or origin (CWE-829, CSP script-src 'self').
 *   - Failures show a plain message; nothing is evaluated from the page.
 *
 * Dependencies: core.js, scenes/*.js (same origin).
 */

const ID = /^[a-z0-9][a-z0-9-]{0,48}$/;

/** Load one scene into its element. */
async function start(host) {
  if (host.dataset.labStarted) return;
  host.dataset.labStarted = '1';
  const id = host.dataset.labScene || '';
  // SECURITY: allow-listed id, fixed relative folder (CWE-829).
  if (!ID.test(id)) { host.textContent = 'Unknown scene.'; return; }
  try {
    const [{ LabPlayer }, mod] = await Promise.all([import('./core.js'), import(`./scenes/${id}.js`)]);
    const player = new LabPlayer(host, mod.default, { autoplay: host.hasAttribute('data-lab-autoplay') });
    host.labPlayer = player;
  } catch (err) {
    host.textContent = '';
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = 'This scene could not start in this browser.';
    host.append(p);
    console.error('[lab]', id, err);
  }
}

const hosts = [...document.querySelectorAll('.lab-embed[data-lab-scene]')];
if ('IntersectionObserver' in window) {
  const io = new IntersectionObserver((entries) => {
    for (const en of entries) {
      if (en.isIntersecting) { io.unobserve(en.target); start(en.target); }
    }
  }, { rootMargin: '600px 0px' });
  for (const h of hosts) io.observe(h);
} else {
  for (const h of hosts) start(h);
}
