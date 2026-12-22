/**
 * File: site/assets/lab/boot.js
 * Purpose: Lazy-load and mount every Visual Lab scene of this site
 *          (`.lab-embed[data-lab-scene]`). Every lab ships two views: one that
 *          walks through the steps (`./scenes/<id>.js`, the "Claude view") and
 *          one that charts the numbers (`./scenes-gemini/<id>.js`, the "Gemini
 *          view"), with a toolbar to switch between them in place. Switching
 *          destroys the old view first so WebGL resources are released.
 *
 * Inputs:  `data-lab-scene` (allow-listed scene ID), optional `data-lab-autoplay`,
 *          optional `?visualizer=structural|claude|gemini` URL query parameter,
 *          and `localStorage` key `nexus.lab.visualizer`.
 * Outputs: switcher toolbar + `LabPlayer` instance mounted into the embed host.
 *
 * Trust boundary: URL query parameters and `data-lab-scene` attributes are
 *          validated against an explicit scene-ID allow-list and fixed relative
 *          import prefixes before calling dynamic `import()`.
 *
 * Security controls:
 *   - CWE-829 / CSP (`script-src 'self'`): scene IDs must match `ID` regex AND
 *     exist in `CLAUDE_SCENES` / `GEMINI_SCENES`; modules load strictly from
 *     same-origin `./scenes/` or `./scenes-gemini/`.
 *   - CWE-79 / CSP (`style-src 'self'`): zero `innerHTML`, zero inline styles;
 *     all text written via `textContent`.
 *   - CWE-400: calls `player.destroy()` before switching engines to release
 *     Three.js geometries, materials, RAF loops, and WebGL contexts cleanly.
 *
 * Dependencies: `./core.js`, `./scenes/*.js`, `./scenes-gemini/*.js`.
 */

const ID = /^[a-z0-9][a-z0-9-]{0,48}$/;
const STORAGE_KEY = 'nexus.lab.visualizer';

/** Structural Visualizer scenes (`./scenes/<id>.js`). */
const CLAUDE_SCENES = new Set([
  'audit-chain',
  'batching',
  'capability-router',
  'catdb-and-site-learning',
  'conversation-memory',
  'cycle-modes',
  'dbrt-architecture',
  'direct-loading',
  'dynamic-slicing',
  'embodied-databases',
  'experience-memory',
  'file-formats',
  'fit-check',
  'gpu-safety',
  'held-tool-calls',
  'mid-prompt-injection',
  'model-detection-and-tagging',
  'model-fusion',
  'model-growth-fusion-dp',
  'native-backported-runtimes',
  'network-training',
  'neuro-synaptic',
  'omnimodal-cortex-mpx',
  'packer-memory-and-safeguards',
  'paged-kv-speculative-serving',
  'peer-swarm',
  'private-updates',
  'prompt-reuse',
  'quantised-weights',
  'quick-decisions',
  'remembered-answers',
  'rubiks-cube',
  'rubiks-flow-topologies',
  'sandbox-os-airlock',
  'settings-share-codes',
  'site-learning',
  'sliced-execution',
  'sqlite-nx-cognitive-workspace',
  'sweep-modes',
  'ternary-absmean-kernels',
  'tool-pipeline',
]);

/** Gemini 3D Packet & Math Simulation scenes (`./scenes-gemini/<id>.js`). */
const GEMINI_SCENES = new Set([
  'audit-chain',
  'batching',
  'capability-router',
  'catdb-and-site-learning',
  'conversation-memory',
  'cycle-modes',
  'dbrt-architecture',
  'direct-loading',
  'dynamic-slicing',
  'embodied-databases',
  'experience-memory',
  'file-formats',
  'fit-check',
  'gpu-safety',
  'held-tool-calls',
  'mid-prompt-injection',
  'model-detection-and-tagging',
  'model-fusion',
  'model-growth-fusion-dp',
  'native-backported-runtimes',
  'network-training',
  'neuro-synaptic',
  'omnimodal-cortex-mpx',
  'packer-memory-and-safeguards',
  'paged-kv-speculative-serving',
  'peer-swarm',
  'private-updates',
  'prompt-reuse',
  'quantised-weights',
  'quick-decisions',
  'remembered-answers',
  'rubiks-cube',
  'rubiks-flow-topologies',
  'sandbox-os-airlock',
  'settings-share-codes',
  'site-learning',
  'sliced-execution',
  'sqlite-nx-cognitive-workspace',
  'sweep-modes',
  'ternary-absmean-kernels',
  'tool-pipeline',
]);

/** Read preferred visualizer engine ('claude' | 'gemini'), validated strictly. */
function readPreferredEngine() {
  try {
    const qp = (new URLSearchParams(window.location.search).get('visualizer') || '').toLowerCase();
    if (qp === 'claude' || qp === 'structural') return 'claude';
    if (qp === 'gemini') return 'gemini';
  } catch { /* ignore malformed URL */ }
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === 'claude' || saved === 'gemini') return saved;
  } catch { /* storage blocked */ }
  return 'claude';
}

/** Persist preferred visualizer engine safely. */
function savePreferredEngine(engine) {
  if (engine !== 'claude' && engine !== 'gemini') return;
  try { window.localStorage.setItem(STORAGE_KEY, engine); } catch { /* ignore */ }
}

/** Create a DOM node with class and textContent (CWE-79). */
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

/** Load one lab into its host container with live dual-engine switcher. */
async function start(host) {
  if (host.dataset.labStarted) return;
  host.dataset.labStarted = '1';
  const id = host.dataset.labScene || '';
  // SECURITY: strict allow-list check prevents arbitrary relative module loading (CWE-829).
  if (!ID.test(id) || (!CLAUDE_SCENES.has(id) && !GEMINI_SCENES.has(id))) {
    host.textContent = 'Unknown Visual Lab scene.';
    return;
  }

  const hasClaude = CLAUDE_SCENES.has(id);
  const hasGemini = GEMINI_SCENES.has(id);
  const autoplay = host.hasAttribute('data-lab-autoplay');

  host.textContent = '';
  const switcher = el('div', 'lab-switcher');
  switcher.setAttribute('role', 'toolbar');
  switcher.setAttribute('aria-label', 'Visualizer engine selector');
  const stageHost = el('div', 'lab-stage-host');

  let activeEngine = hasClaude && hasGemini ? readPreferredEngine() : (hasClaude ? 'claude' : 'gemini');
  let player = null;
  let loadSeq = 0;

  let btnStructural = null;
  let btnGemini = null;

  if (hasClaude && hasGemini) {
    switcher.append(el('span', 'lab-switcher-label', 'Visualizer:'));
    const grp = el('div', 'lab-switcher-group');
    btnStructural = el('button', 'btn lab-sw-btn', 'Claude view: the steps');
    btnStructural.type = 'button';
    btnStructural.dataset.engine = 'claude';
    btnGemini = el('button', 'btn lab-sw-btn', 'Gemini view: the numbers');
    btnGemini.type = 'button';
    btnGemini.dataset.engine = 'gemini';
    grp.append(btnStructural, btnGemini);
    const note = el('span', 'lab-switcher-note', 'Two views of the same lab. Switch any time.');
    switcher.append(grp, note);
  } else if (hasGemini) {
    switcher.append(
      el('span', 'lab-switcher-label', 'Visualizer:'),
      el('span', 'chip chip-req', 'Gemini view'),
      el('span', 'lab-switcher-note', 'Interactive 3D scene. Its numbers are worked examples, not measurements.'),
    );
  }

  if (switcher.childNodes.length) host.append(switcher);
  host.append(stageHost);

  const syncButtons = () => {
    if (btnStructural) {
      btnStructural.classList.toggle('is-on', activeEngine === 'claude');
      btnStructural.setAttribute('aria-pressed', String(activeEngine === 'claude'));
    }
    if (btnGemini) {
      btnGemini.classList.toggle('is-on', activeEngine === 'gemini');
      btnGemini.setAttribute('aria-pressed', String(activeEngine === 'gemini'));
    }
    host.dataset.labEngine = activeEngine;
  };

  const mount = async (engine) => {
    const seq = ++loadSeq;
    activeEngine = engine;
    syncButtons();
    if (player && typeof player.destroy === 'function') {
      player.destroy();
      player = null;
    }
    stageHost.textContent = '';
    stageHost.append(el('p', 'muted lab-loading', `Loading the ${engine === 'gemini' ? 'Gemini' : 'Claude'} view …`));
    try {
      // SECURITY: fixed allow-listed same-origin relative module paths only (CWE-829).
      const modPath = engine === 'gemini' ? `./scenes-gemini/${id}.js` : `./scenes/${id}.js`;
      const [{ LabPlayer }, mod] = await Promise.all([import('./core.js'), import(modPath)]);
      if (seq !== loadSeq) return;
      player = new LabPlayer(stageHost, mod.default, { autoplay });
      host.labPlayer = player;
    } catch (err) {
      if (seq !== loadSeq) return;
      stageHost.textContent = '';
      stageHost.append(el('p', 'muted', 'This 3D scene could not start in this browser.'));
      console.error('[lab]', engine, id, err);
    }
  };

  if (btnStructural) {
    btnStructural.addEventListener('click', () => {
      if (activeEngine === 'claude') return;
      savePreferredEngine('claude');
      mount('claude');
    });
  }
  if (btnGemini) {
    btnGemini.addEventListener('click', () => {
      if (activeEngine === 'gemini') return;
      savePreferredEngine('gemini');
      mount('gemini');
    });
  }

  await mount(activeEngine);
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
