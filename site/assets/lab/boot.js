/**
 * File: site/assets/lab/boot.js
 * Purpose: Start every Visual Lab scene on a page. Each `.lab-embed[data-lab-scene]`
 *          element names a scene; its module and three.js load only when the
 *          element comes near the viewport. When a scene ships both the original
 *          Claude visualizer (`scenes/<id>.js`, kept untouched) and a Gemini 3D
 *          math/runtime simulation (`scenes-gemini/<id>.js`), this loader renders
 *          a switcher bar so the reader can toggle between both visualizers live.
 *
 * Inputs:  data-lab-scene (scene id), data-lab-autoplay (optional flag),
 *          optional `?visualizer=claude|gemini` URL query parameter,
 *          and localStorage key `nexus.lab.visualizer`.
 * Outputs: a switcher bar (when dual-engine) + a LabPlayer per element (see core.js).
 *
 * Security controls:
 *   - Scene ids are validated against an allow-list regex AND explicit scene sets
 *     and imported only from fixed same-origin relative folders (`./scenes/` or
 *     `./scenes-gemini/`) so markup or query params can never cause arbitrary
 *     module loading (CWE-829, CSP `script-src 'self'`).
 *   - All DOM nodes use `textContent` and CSS classes, never `innerHTML` or
 *     inline styles (CWE-79, CSP `style-src 'self'`).
 *
 * Dependencies: core.js, scenes/*.js, scenes-gemini/*.js (same origin).
 */

const ID = /^[a-z0-9][a-z0-9-]{0,48}$/;
const STORAGE_KEY = 'nexus.lab.visualizer';

/** Original Claude visualizer scenes (preserved byte-for-byte untouched). */
const CLAUDE_SCENES = new Set([
  'capability-router',
  'direct-loading',
  'dynamic-slicing',
  'file-formats',
  'mid-prompt-injection',
  'network-training',
  'neuro-synaptic',
  'peer-swarm',
  'rubiks-cube',
  'sliced-execution',
  'sweep-modes',
  'tool-pipeline',
  'rubiks-flow-topologies',
  'cycle-modes',
  'native-backported-runtimes',
  'ternary-absmean-kernels',
  'sandbox-os-airlock',
  'omnimodal-cortex-mpx',
  'model-detection-and-tagging',
  'paged-kv-speculative-serving',
  'model-growth-fusion-dp',
  'packer-memory-and-safeguards',
  'dbrt-architecture',
  'catdb-and-site-learning',
  'experience-memory',
  'embodied-databases',
  'sqlite-nx-cognitive-workspace',
  'nxdb-physics-bounds',
  'nxdb-storage-probe',
  'nxdb-tier-planner',
  'nxdb-batched-ioring',
  'nxdb-sliced-sketches',
  'nxdb-count-min-sketch',
  'nxdb-focal-composer',
  'nxdb-escalation-policy',
  'nxdb-guard-registry',
  'nxdb-wear-budget',
  'nxdb-commit-journal',
  'nxdb-lazy-router',
  'nxdb-moe-placement',
  'nxdb-polyglot-nxm',
  'nxdb-body-records',
  'mdc-cpu-topology',
  'mdc-bandwidth-knee',
  'mdc-numa-pools',
  'mdc-wgpu-safety-ring',
  'mdc-multi-gpu-pipeline',
  'mdc-cubecl-backend',
  'rtm-exact-hsum-kernels',
  'rtm-batched-q8-matvec',
  'rtm-shared-prefix-attn',
  'rtm-tensor-dedup',
  'lat-speculative-lookup',
  'lat-kv-residency-budget',
  'fm-segment-encryption',
  'fm-neural-raid',
  'fm-occ-blackboard',
  'fm-lease-broker',
  'fm-stagnation-escape',
  'fm-airlock-concept-map',
  'fm-dpapi-key-sealing',
  'fm-sla-memory-envelope',
  'fm-nxrepro-replay',
  'fm-epistemic-calibration',
  'conv-gguf-to-nxdb',
  'conv-ollama-blob-import',
  'conv-safetensors-nx',
  'grow-depth-upscaling',
  'grow-ffn-widening',
  'grow-moe-upcycling',
  'merge-ties-dare-slerp',
  'self-train-growth-caps',
  'nxu-signed-deltas',
  'dba-category-adapters',
  'vision-clip-encoder-cache',
  'diffusion-dit-latent-cache',
  'audio-musicgen-streaming',
  'audio-voxtral-duplex',
  'ogec-barge-in-vad',
  'emb-screen-atlas-dhash',
  'emb-task-ledger-leases',
  'emb-code-graph-replace',
  'emb-blind-secret-vault',
  'emb-vocal-gesture-synth',
  'alr-engine-protocol-v1',
  'alr-python-reference-engine',
  'alr-cpp-kernel-abi',
  'alr-conformance-harness',
  'swm-fit-card-routing',
  'swm-nat-stun-quic',
  'swm-signed-lesson-bundles',
  'proxy-n-engine-router',
]);

/** Gemini 3D mathematical & runtime simulation scenes (12 dual-engine + 15 extended). */
const GEMINI_SCENES = new Set([
  'capability-router',
  'direct-loading',
  'dynamic-slicing',
  'file-formats',
  'mid-prompt-injection',
  'network-training',
  'neuro-synaptic',
  'peer-swarm',
  'rubiks-cube',
  'sliced-execution',
  'sweep-modes',
  'tool-pipeline',
  'rubiks-flow-topologies',
  'cycle-modes',
  'native-backported-runtimes',
  'ternary-absmean-kernels',
  'sandbox-os-airlock',
  'omnimodal-cortex-mpx',
  'model-detection-and-tagging',
  'paged-kv-speculative-serving',
  'model-growth-fusion-dp',
  'packer-memory-and-safeguards',
  'dbrt-architecture',
  'catdb-and-site-learning',
  'experience-memory',
  'embodied-databases',
  'sqlite-nx-cognitive-workspace',
  'nxdb-physics-bounds',
  'nxdb-storage-probe',
  'nxdb-tier-planner',
  'nxdb-batched-ioring',
  'nxdb-sliced-sketches',
  'nxdb-count-min-sketch',
  'nxdb-focal-composer',
  'nxdb-escalation-policy',
  'nxdb-guard-registry',
  'nxdb-wear-budget',
  'nxdb-commit-journal',
  'nxdb-lazy-router',
  'nxdb-moe-placement',
  'nxdb-polyglot-nxm',
  'nxdb-body-records',
  'mdc-cpu-topology',
  'mdc-bandwidth-knee',
  'mdc-numa-pools',
  'mdc-wgpu-safety-ring',
  'mdc-multi-gpu-pipeline',
  'mdc-cubecl-backend',
  'rtm-exact-hsum-kernels',
  'rtm-batched-q8-matvec',
  'rtm-shared-prefix-attn',
  'rtm-tensor-dedup',
  'lat-speculative-lookup',
  'lat-kv-residency-budget',
  'fm-segment-encryption',
  'fm-neural-raid',
  'fm-occ-blackboard',
  'fm-lease-broker',
  'fm-stagnation-escape',
  'fm-airlock-concept-map',
  'fm-dpapi-key-sealing',
  'fm-sla-memory-envelope',
  'fm-nxrepro-replay',
  'fm-epistemic-calibration',
  'conv-gguf-to-nxdb',
  'conv-ollama-blob-import',
  'conv-safetensors-nx',
  'grow-depth-upscaling',
  'grow-ffn-widening',
  'grow-moe-upcycling',
  'merge-ties-dare-slerp',
  'self-train-growth-caps',
  'nxu-signed-deltas',
  'dba-category-adapters',
  'vision-clip-encoder-cache',
  'diffusion-dit-latent-cache',
  'audio-musicgen-streaming',
  'audio-voxtral-duplex',
  'ogec-barge-in-vad',
  'emb-screen-atlas-dhash',
  'emb-task-ledger-leases',
  'emb-code-graph-replace',
  'emb-blind-secret-vault',
  'emb-vocal-gesture-synth',
  'alr-engine-protocol-v1',
  'alr-python-reference-engine',
  'alr-cpp-kernel-abi',
  'alr-conformance-harness',
  'swm-fit-card-routing',
  'swm-nat-stun-quic',
  'swm-signed-lesson-bundles',
  'proxy-n-engine-router',
]);

/** Read preferred visualizer engine ('claude' | 'gemini'), validated strictly. */
function readPreferredEngine() {
  try {
    const qp = new URLSearchParams(window.location.search).get('visualizer');
    if (qp === 'claude' || qp === 'gemini') return qp;
  } catch { /* ignore malformed URL */ }
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === 'claude' || saved === 'gemini') return saved;
  } catch { /* storage disabled */ }
  return 'claude';
}

/** Persist preferred visualizer engine safely. */
function savePreferredEngine(engine) {
  if (engine !== 'claude' && engine !== 'gemini') return;
  try { window.localStorage.setItem(STORAGE_KEY, engine); } catch { /* ignore */ }
}

/** Create an element with class and text (CWE-79: textContent only). */
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

/** Load one scene into its element, mounting the Claude/Gemini switcher when both exist. */
async function start(host) {
  if (host.dataset.labStarted) return;
  host.dataset.labStarted = '1';
  const id = host.dataset.labScene || '';
  // SECURITY: allow-listed id and fixed relative folder (CWE-829).
  if (!ID.test(id) || (!CLAUDE_SCENES.has(id) && !GEMINI_SCENES.has(id))) {
    host.textContent = 'Unknown scene.';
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

  let btnClaude = null;
  let btnGemini = null;
  let statusBadge = null;

  if (hasClaude && hasGemini) {
    switcher.append(el('span', 'lab-switcher-label', 'Visualizer:'));
    const grp = el('div', 'lab-switcher-group');
    btnClaude = el('button', 'btn lab-sw-btn', 'Claude Visualizer (Original)');
    btnClaude.type = 'button';
    btnClaude.dataset.engine = 'claude';
    btnGemini = el('button', 'btn lab-sw-btn', 'Gemini Visualizer (3D Math & Runtime Sim)');
    btnGemini.type = 'button';
    btnGemini.dataset.engine = 'gemini';
    grp.append(btnClaude, btnGemini);
    statusBadge = el('span', 'lab-switcher-note', 'Original Claude visualizer preserved untouched · switch anytime');
    switcher.append(grp, statusBadge);
  } else if (hasGemini) {
    switcher.append(
      el('span', 'lab-switcher-label', 'Visualizer:'),
      el('span', 'chip chip-req', 'Gemini 3D Math & Runtime Simulation'),
      el('span', 'lab-switcher-note', 'Interactive Three.js simulation with live formulas and runtime telemetry'),
    );
  }

  if (switcher.childNodes.length) host.append(switcher);
  host.append(stageHost);

  const syncButtons = () => {
    if (btnClaude) {
      btnClaude.classList.toggle('is-on', activeEngine === 'claude');
      btnClaude.setAttribute('aria-pressed', String(activeEngine === 'claude'));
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
    stageHost.append(el('p', 'muted lab-loading', `Loading ${engine === 'gemini' ? 'Gemini 3D simulation' : 'Claude visualizer'} …`));
    try {
      // SECURITY: fixed allow-listed relative module paths only (CWE-829).
      const modPath = engine === 'gemini' ? `./scenes-gemini/${id}.js` : `./scenes/${id}.js`;
      const [{ LabPlayer }, mod] = await Promise.all([import('./core.js'), import(modPath)]);
      if (seq !== loadSeq) return; // superseded by a newer toggle click
      player = new LabPlayer(stageHost, mod.default, { autoplay });
      host.labPlayer = player;
    } catch (err) {
      if (seq !== loadSeq) return;
      stageHost.textContent = '';
      stageHost.append(el('p', 'muted', 'This scene could not start in this browser.'));
      console.error('[lab]', engine, id, err);
    }
  };

  if (btnClaude) {
    btnClaude.addEventListener('click', () => {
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
