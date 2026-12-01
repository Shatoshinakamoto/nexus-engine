/**
 * File: site/assets/lab/scenes/capability-router.js
 * Purpose: Visual Lab scene "Capability router". A port of CapabilityRouter::route
 *          and plan_load from crates/nexus-runtime/src/capability_router.rs
 *          (UNX-RUN-04): each request names a task and its media kinds; candidates
 *          are the components with that task that take every requested medium,
 *          sorted by priority (then id); an already-loaded candidate wins; otherwise
 *          the chosen one is planned for load and loaded components are evicted under
 *          the policy (lru, largest-first, priority-then-lru) until the byte budget
 *          and the max_loaded cap hold. Pinned components are never evicted. No
 *          candidate -> "no-route" with a named reason; no evictable victim -> refused.
 *
 * The components and requests are an example set (sizes are typical for these model
 *          kinds); the rules are the code's. The router is bookkeeping: real loads
 *          go through the memory arbiter, the supervisor and the engine.
 *
 * Security: pure function of its parameters; text via the player's label API.
 * Dependencies: ../core.js
 */

import { THREE, bytes, lerp, snap } from '../core.js';

const GiB = 1024 ** 3;
const COMPONENTS = [
  { id: 'qwen2.5-0.5b', task: 'text-generation', media: ['text'], gib: 0.7, priority: 1, color: 'accent' },
  { id: 'qwen2.5-7b', task: 'text-generation', media: ['text'], gib: 5.2, priority: 5, color: 'accent' },
  { id: 'gemma3-4b-vision', task: 'image-text-to-text', media: ['text', 'image'], gib: 3.4, priority: 3, color: 'violet' },
  { id: 'whisper-small', task: 'automatic-speech-recognition', media: ['audio'], gib: 0.9, priority: 2, color: 'cyan' },
  { id: 'tts-82m', task: 'text-to-speech', media: ['text'], gib: 0.4, priority: 2, color: 'cyan' },
  { id: 'sd-turbo', task: 'text-to-image', media: ['text'], gib: 2.6, priority: 2, color: 'orange' },
  { id: 'minilm-l6', task: 'feature-extraction', media: ['text'], gib: 0.1, priority: 1, color: 'green', pinned: true },
];
const REQUESTS = [
  { task: 'feature-extraction', media: ['text'], what: 'embed a document' },
  { task: 'text-generation', media: ['text'], what: 'chat' },
  { task: 'image-text-to-text', media: ['text', 'image'], what: 'describe a photo' },
  { task: 'automatic-speech-recognition', media: ['audio'], what: 'transcribe a voice note' },
  { task: 'text-generation', media: ['text'], what: 'chat again' },
  { task: 'text-to-image', media: ['text'], what: 'draw a picture' },
  { task: 'video-text-to-text', media: ['text', 'video'], what: 'summarise a video' },
  { task: 'text-to-speech', media: ['text'], what: 'read the reply aloud' },
  { task: 'image-text-to-text', media: ['text', 'image'], what: 'another photo' },
];
const POLICIES = ['lru', 'largest-first', 'priority-then-lru'];

function simulate(p) {
  const policy = POLICIES[p.policy];
  const budget = p.budget * GiB;
  const maxLoaded = p.maxLoaded;
  const comps = COMPONENTS.map((c) => ({ ...c, bytes: c.gib * GiB, loaded: !!c.pinned, last: 0 }));
  let op = 0;
  const state = { comps: [], req: null, decision: null, log: [], policy, budget, maxLoaded, chosen: null, evicted: [], candidates: [] };
  const sync = () => { state.comps = comps.map((c) => ({ id: c.id, loaded: c.loaded, last: c.last, pinned: !!c.pinned })); };
  sync();
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.8) => { sync(); steps.push({ title, text, dur, snap: snap(state) }); };
  push('Registered components', `${comps.length} components are registered, each with a task label, the media kinds it takes, a memory estimate and a priority. The embedding model is pinned (always loaded, never evicted). Budget ${bytes(budget)}, at most ${maxLoaded} loaded, eviction policy "${policy}".`, 2.6);
  for (const r of REQUESTS) {
    state.req = r; state.chosen = null; state.evicted = []; state.decision = null;
    const cands = comps.filter((c) => c.task === r.task && r.media.every((m) => c.media.includes(m)))
      .sort((a, b) => b.priority - a.priority || a.id.localeCompare(b.id));
    state.candidates = cands.map((c) => c.id);
    if (!cands.length) {
      const anyTask = comps.some((c) => c.task === r.task);
      const reason = anyTask ? `no component serving task '${r.task}' takes the requested media kinds (${r.media.join(', ')})` : `no component declares task '${r.task}'`;
      state.decision = { outcome: 'no-route', reason };
      state.log.push({ text: `${r.what}: no-route`, cls: 'bad' });
      push(`Request: ${r.what}`, `task "${r.task}", media [${r.media.join(', ')}]. ${reason[0].toUpperCase()}${reason.slice(1)}. The router answers no-route with the reason instead of guessing.`, 2.2);
      continue;
    }
    const loadedFirst = cands.find((c) => c.loaded);
    const chosen = loadedFirst || cands[0];
    op += 1; chosen.last = op;
    state.chosen = chosen.id;
    if (chosen.loaded) {
      state.decision = { outcome: 'routed', reason: 'the component is loaded' };
      state.log.push({ text: `${r.what} → ${chosen.id} (loaded)`, cls: 'good' });
      push(`Request: ${r.what}`, `task "${r.task}", media [${r.media.join(', ')}]. Candidates by priority: ${state.candidates.join(', ')}. ${chosen.id} is already loaded, so it serves the request with no load.${cands[0] !== chosen ? ` (${cands[0].id} has a higher priority but is not loaded: a loaded candidate wins.)` : ''}`, 2.2);
      continue;
    }
    // plan_load: evict per policy until bytes and count fit.
    const evict = [];
    let refused = null;
    if (chosen.bytes > budget) refused = `component '${chosen.id}' needs ${bytes(chosen.bytes)} and exceeds the configured budget of ${bytes(budget)}`;
    while (!refused) {
      const live = comps.filter((c) => c.loaded && !evict.includes(c));
      const used = live.reduce((a, c) => a + c.bytes, 0);
      if (used + chosen.bytes <= budget && live.length < maxLoaded) break;
      const victims = live.filter((c) => !c.pinned && c !== chosen);
      if (!victims.length) { refused = `no evictable victim under the '${policy}' policy frees room for component '${chosen.id}'`; break; }
      victims.sort((a, b) => {
        if (policy === 'lru') return a.last - b.last;
        if (policy === 'largest-first') return b.bytes - a.bytes || a.last - b.last;
        return a.priority - b.priority || a.last - b.last;
      });
      evict.push(victims[0]);
    }
    if (refused) {
      state.decision = { outcome: 'refused', reason: refused };
      state.log.push({ text: `${r.what}: refused`, cls: 'bad' });
      push(`Request: ${r.what}`, `${refused[0].toUpperCase()}${refused.slice(1)}. The plan is refused, never clamped.`, 2.2);
      continue;
    }
    state.evicted = evict.map((c) => c.id);
    state.decision = { outcome: 'routed', reason: 'the component is planned for load under the configured policy' };
    push(`Request: ${r.what}`, `task "${r.task}", media [${r.media.join(', ')}]. Candidates by priority: ${state.candidates.join(', ')}; none is loaded, so ${chosen.id} (priority ${chosen.priority}) is planned for load.${evict.length ? ` To fit ${bytes(budget)} and ${maxLoaded} loaded, the ${policy} policy evicts ${evict.map((c) => c.id).join(', ')} (${bytes(evict.reduce((a, c) => a + c.bytes, 0))}).` : ' It fits without evictions.'}`, 2.4);
    for (const c of evict) c.loaded = false;
    chosen.loaded = true;
    state.log.push({ text: `${r.what} → ${chosen.id}${evict.length ? ` (evict ${evict.map((c) => c.id).join(', ')})` : ''}`, cls: 'hot' });
    push(`Apply the plan: load ${chosen.id}`, `Bookkeeping records ${chosen.id} as loaded${evict.length ? ` and ${evict.map((c) => c.id).join(', ')} as unloaded` : ''}. The real load is the engine's job, admitted by the memory arbiter against the device budget.`, 1.4);
  }
  state.req = null; state.chosen = null; state.evicted = []; state.decision = null;
  push('Compare the policies', 'Run the same requests again with another eviction policy, a smaller budget or a lower max-loaded cap and watch which component gives way.', 2.4);
  return { initial, steps };
}

function build(ctx) {
  const g = new THREE.Group(); ctx.root.add(g);
  const view = { g, blocks: new Map() };
  const shelf = ctx.box(17, 0.15, 3.2, 'surface-2', { opacity: 0.6 }); shelf.position.set(2.4, -2.6, 0); g.add(shelf);
  const ram = ctx.box(17, 3.6, 3.2, 'accent', { opacity: 0.05, edgeColor: 'accent' }); ram.position.set(2.4, 2.6, 0); g.add(ram);
  ctx.label('shelf').set('registered, not loaded', 'descriptor only', 'title').at(2.4, -3.5, 1.7).show();
  ctx.label('ramt').set('loaded (router bookkeeping)', '', 'title').at(0.4, 4.85, 0).show();
  view.hub = new THREE.Mesh(new THREE.OctahedronGeometry(0.9), ctx.mat('violet', { emissive: 0.35 }));
  view.hub.position.set(-8.6, 0.2, 0); g.add(view.hub);
  ctx.label('hub').set('capability router', 'task + media → component', 'packet').at(-8.6, -1.1, 0).show();
  view.req = ctx.box(0.7, 0.7, 0.7, 'amber', { emissive: 0.4 }); g.add(view.req);
  view.arrow = ctx.line([[0, 0, 0], [1, 0, 0]], 'amber'); view.arrow.frustumCulled = false; g.add(view.arrow);
  COMPONENTS.forEach((c, i) => {
    const h = 0.4 + c.gib * 0.38;
    const b = ctx.box(1.5, h, 1.5, c.color, { opacity: 0.85 });
    g.add(b);
    view.blocks.set(c.id, { b, h, x: -4.5 + i * 2.3 });
  });
  view.budget = ctx.label('budget');
  return view;
}

function draw(view, from, to, k, ctx) {
  const fl = new Map(from.comps.map((c) => [c.id, c]));
  for (const c of to.comps) {
    const v = view.blocks.get(c.id);
    const was = fl.get(c.id)?.loaded;
    const y0 = was ? 0.9 + v.h / 2 : -2.5 + v.h / 2;
    const y1 = c.loaded ? 0.9 + v.h / 2 : -2.5 + v.h / 2;
    v.b.position.set(v.x, lerp(y0, y1, k), 0);
    const chosen = to.chosen === c.id; const ev = to.evicted.includes(c.id);
    const desc = COMPONENTS.find((x) => x.id === c.id);
    ctx.paint(v.b, ev ? 'red' : desc.color, { opacity: c.loaded || chosen ? 0.95 : 0.45, emissive: chosen ? 0.5 : 0 });
    const cand = to.candidates.includes(c.id) && to.req;
    ctx.label(`c-${c.id}`).set(c.id, `${desc.task.replace('automatic-speech-recognition', 'speech-recognition')} · ${desc.gib} GiB · p${desc.priority}${c.pinned ? ' · pinned' : ''}`, chosen ? 'hot' : ev ? 'bad' : cand ? 'warn' : 'plain')
      .at(v.x, v.b.position.y + v.h / 2 + 0.55 + (COMPONENTS.findIndex((x) => x.id === c.id) % 2) * 0.62, 0).show();
  }
  // Request packet: from the left into the hub, then to the chosen component.
  const show = !!to.req;
  view.req.visible = show;
  const hubP = view.hub.position;
  let target = hubP.clone().add(new THREE.Vector3(0, 0, 0));
  if (to.chosen) { const v = view.blocks.get(to.chosen); target = v.b.position.clone(); }
  const start = new THREE.Vector3(-11.6, 0.2, 0);
  const pos = k < 0.5 ? start.clone().lerp(hubP, k * 2) : hubP.clone().lerp(target, (k - 0.5) * 2);
  view.req.position.copy(pos);
  const arr = view.arrow.geometry.attributes.position.array;
  arr.set([hubP.x, hubP.y, hubP.z, target.x, target.y, target.z]);
  view.arrow.geometry.attributes.position.needsUpdate = true;
  view.arrow.visible = show && !!to.chosen && k > 0.5;
  ctx.label('req').set(to.req ? to.req.what : '', to.req ? `${to.req.task} [${to.req.media.join(', ')}]` : '', 'warn').at(pos.x, pos.y + (k > 0.5 ? 2.6 : 1), pos.z).show(show && k < 0.85);
  ctx.label('dec').set(to.decision ? to.decision.outcome : '', to.decision ? to.decision.reason : '', to.decision && to.decision.outcome === 'routed' ? 'good' : 'bad').at(-2.0, 6.3, 0).show(!!to.decision && k > 0.5);
  const used = to.comps.filter((c) => c.loaded).reduce((a, c) => a + COMPONENTS.find((x) => x.id === c.id).gib, 0);
  ctx.label('budget').set(`budget ${bytes(to.budget)} · max ${to.maxLoaded} loaded`, `in use ${used.toFixed(1)} GiB`, 'hot').at(8.6, 4.85, 0).show();
}

function panel(to) {
  const used = to.comps.filter((c) => c.loaded).reduce((a, c) => a + COMPONENTS.find((x) => x.id === c.id).gib * GiB, 0);
  return [
    { title: 'Budget', meter: { total: to.budget, parts: [{ value: used, cls: 'violet' }], left: `loaded ${bytes(used)}`, right: `budget ${bytes(to.budget)}` } },
    { kv: [
      ['policy', to.policy, 'hot'], ['max loaded', String(to.maxLoaded)],
      ['loaded now', String(to.comps.filter((c) => c.loaded).length)],
      ['request', to.req ? to.req.what : '-'], ['decision', to.decision ? to.decision.outcome : '-', to.decision ? (to.decision.outcome === 'routed' ? 'good' : 'bad') : ''],
    ] },
    { title: 'Components', table: { head: ['id', 'state', 'last use'], rows: to.comps.map((c) => ({ cells: [c.id, c.loaded ? (c.pinned ? 'loaded, pinned' : 'loaded') : 'registered', c.last ? `#${c.last}` : '-'], cls: to.chosen === c.id ? 'hot' : to.evicted.includes(c.id) ? 'bad' : c.loaded ? '' : 'dim' })) } },
    { title: 'Decisions', log: to.log.length ? to.log : [{ text: 'none yet', cls: '' }] },
    { title: 'Rules (capability_router.rs)', formula: 'candidates = task match ∧ takes all media\norder: priority ↓, then id\nchosen = first loaded candidate, else first\nfit: used + size ≤ budget ∧ loaded < max\nvictim: lru | largest-first |\n        priority-then-lru  (never pinned)' },
  ];
}

export default {
  title: 'Capability router',
  camera: { pos: [0, 5.5, 23], target: [0.3, 1.0, 0], fov: 42 },
  legend: [['amber', 'request'], ['violet', 'router / vision model'], ['accent', 'text models'], ['cyan', 'speech'], ['orange', 'image generation'], ['green', 'embeddings (pinned)'], ['red', 'evicted']],
  params: [
    { id: 'policy', label: 'Eviction policy', min: 0, max: 2, value: 0, format: (v) => POLICIES[v] },
    { id: 'budget', label: 'Budget', min: 4, max: 16, value: 8, unit: 'GiB' },
    { id: 'maxLoaded', label: 'Max loaded', min: 2, max: 6, value: 3 },
  ],
  simulate,
  build,
  draw,
  panel,
};
