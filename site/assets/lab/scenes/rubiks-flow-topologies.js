/**
 * File: site/assets/lab/scenes/rubiks-flow-topologies.js
 * Purpose: Structural Visual Lab scene comparing the 6 Rubik's Cube slice execution
 *          topologies (Ring, Orthogonal Commutator, Diagonal Wavefront, Latin-Square
 *          Interleave, Toroidal Swarm Face-Swap, Adaptive Memory-Pressure Twist).
 *
 * Security: Pure deterministic simulation of clamped UI inputs; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const TOPOLOGIES = {
  ring: { label: '1 · Cyclic Layer Ring', gen: 'R_Z (mod N)', coal: 1.0, bus: 0.92, note: 'Cohort sessions share every depth slab read once.' },
  commutator: { label: '2 · Orthogonal Commutator', gen: '[A, B] = A·B·A⁻¹·B⁻¹', coal: 0.88, bus: 0.86, note: 'Isolates a 3-cycle of active sub-slices without evicting base slabs.' },
  wavefront: { label: '3 · Diagonal Wavefront', gen: 'z + x ≡ t (mod N)', coal: 0.78, bus: 0.95, note: 'Systolic diagonal firing fills all width channels concurrently.' },
  latin: { label: '4 · Latin-Square Interleave', gen: 'L(z, s) = (z + s) mod N', coal: 0.94, bus: 0.96, note: 'Each session visits one distinct slice with zero bank conflict.' },
  toroidal: { label: '5 · Toroidal Swarm Swap', gen: 'Z_N × Z_N periodic wrap', coal: 0.84, bus: 0.89, note: 'Boundary face activations wrap cleanly to the next peer node.' },
  pressure: { label: '6 · Memory-Pressure Twist', gen: 'Π_mem: N → 2N half-slabs', coal: 0.81, bus: 0.82, note: 'Splits active blocks in half whenever host free RAM tightens.' },
};

function simulate(p, mode) {
  const n = clamp(p.cubeN ?? 4, 2, 6);
  const sessions = clamp(p.sessions ?? 4, 2, n);
  const meta = TOPOLOGIES[mode] || TOPOLOGIES.ring;
  const activeMask = [];
  for (let z = 0; z < n; z++) activeMask.push(-1);

  const state = {
    mode,
    meta,
    n,
    sessions,
    tick: 0,
    activeMask,
    readsSavedPct: Math.round((1 - 1 / sessions) * meta.coal * 100),
    log: [],
  };

  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.6) => steps.push({ title, text, dur, snap: snap(state) });

  push('Mount Rubik’s N×N slice lattice', `${meta.label}: generator ${meta.gen} across ${n} slice planes and ${sessions} concurrent sessions.`, 2.0);

  for (let t = 0; t < n; t++) {
    state.tick = t + 1;
    for (let z = 0; z < n; z++) {
      if (mode === 'ring') state.activeMask[z] = z === t ? 0 : -1;
      else if (mode === 'latin') state.activeMask[z] = (z + t) % sessions;
      else if (mode === 'wavefront') state.activeMask[z] = (z + t) % 2 === 0 ? (t + z) % sessions : -1;
      else state.activeMask[z] = z === (t * (mode === 'commutator' ? 2 : 1)) % n ? t % sessions : -1;
    }
    state.log.push({ text: `Tick ${t + 1}: active slabs = ${state.activeMask.map((s) => (s < 0 ? '·' : `S${s}`)).join(' ')}`, cls: 'good' });
    push(`Step ${t + 1} · ${meta.gen}`, `${meta.note} Weight reuse saves ~${state.readsSavedPct}% memory reads across ${sessions} sessions.`, 1.5);
  }

  return { initial, steps };
}

function build(ctx, p, mode, sim) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const n = sim.initial.n;
  const slabs = [];
  for (let z = 0; z < n; z++) {
    const m = ctx.box(4.8, 0.72, 1.35, 'cyan', { opacity: 0.45 });
    m.position.set(0, (n / 2 - z - 0.5) * 1.1, 0);
    g.add(m);
    slabs.push(m);
  }
  const bus = ctx.box(0.45, n * 1.15, 0.45, 'violet', { opacity: 0.7 });
  bus.position.set(3.2, 0, 0);
  g.add(bus);
  ctx.label('title').set(TOPOLOGIES[mode].label, TOPOLOGIES[mode].gen, 'title').at(0, (n / 2) * 1.1 + 1.0, 0).show();
  ctx.label('bus').set('Cohort Bus', `${Math.round(TOPOLOGIES[mode].bus * 100)}% util`, 'packet').at(3.2, -(n / 2) * 1.1 - 0.5, 0).show();
  return { slabs, bus };
}

function draw(view, from, to, k, ctx) {
  const palette = ['accent', 'green', 'amber', 'violet', 'cyan', 'orange'];
  to.activeMask.forEach((sess, z) => {
    const active = sess >= 0;
    const m = view.slabs[z];
    ctx.paint(m, active ? palette[sess % palette.length] : 'muted', {
      opacity: active ? 0.92 : 0.25,
      emissive: active ? 0.35 : 0,
    });
    m.scale.x = active ? lerp(0.95, 1.06, k) : 0.94;
    ctx.label(`slab_${z}`)
      .set(`Layer slice ${z}`, active ? `Session S${sess} active` : 'resident / idle', active ? 'hot' : 'plain')
      .at(-3.4, (to.n / 2 - z - 0.5) * 1.1, 0)
      .show();
  });
}

function panel(to) {
  return [
    { kv: [['Topology', to.meta.label, 'hot'], ['Generator', to.meta.gen], ['Cube dim N', `${to.n}`], ['Reads coalesced', `${to.readsSavedPct}%`, 'good']] },
    { title: 'Algebraic Schedule', formula: `${to.meta.gen}\nCoalescing base = ${to.meta.coalesceBase ?? to.meta.coal}  · Bus eff = ${Math.round(to.meta.bus * 100)}%` },
    { title: 'Schedule Trace', log: to.log },
  ];
}

export default {
  title: 'Rubik’s Flow Topologies',
  camera: { pos: [0, 1.5, 12.5], target: [0, 0, 0], fov: 44 },
  legend: [['accent', 'Session S0'], ['green', 'Session S1'], ['amber', 'Session S2'], ['violet', 'Cohort Bus'], ['muted', 'Idle slab']],
  modes: { label: 'Flow manner', value: 'latin', options: Object.entries(TOPOLOGIES).map(([id, m]) => ({ id, label: m.label })) },
  params: [
    { id: 'cubeN', label: 'Slice planes (N)', min: 2, max: 6, step: 1, value: 4 },
    { id: 'sessions', label: 'Cohort sessions', min: 2, max: 6, step: 1, value: 4 },
  ],
  simulate,
  build,
  draw,
  panel,
};
