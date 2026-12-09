/**
 * File: site/assets/lab/scenes/sandbox-os-airlock.js
 * Purpose: Structural Visual Lab scene for Bundled OS Sandbox (UNX-SEC) and
 *          `nexus-airlock` Concept-Map interceptor across Linux, Windows & macOS.
 *
 * Security: Deterministic state machine over allow-listed modes; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const SCENARIOS = {
  readonly_airlock: { label: 'Readonly Tool → Airlock', tool: 'linux.build:run', sandbox: true, approval: 'auto', outcome: 'allow' },
  write_approval: { label: 'Write Tool → Owner Approval', tool: 'filesystem:write_file', sandbox: true, approval: 'prompt (SHA-256 args)', outcome: 'allow' },
  unx_helper: { label: 'Model Helper → OS Sandbox', tool: 'unx.invoke (seccomp/JobObj)', sandbox: true, approval: 'isolated', outcome: 'allow' },
  blocked_attack: { label: 'Blocked Attack / Socket Escape', tool: 'shell_exec + (a+)+$', sandbox: true, approval: 'denied', outcome: 'deny' },
};

function simulate(p, mode) {
  const sc = SCENARIOS[mode] || SCENARIOS.readonly_airlock;
  const tok = clamp(p.payloadTokens ?? 1400, 100, 4000);
  const thr = clamp(p.threshold ?? 250, 100, 800);
  const state = {
    mode,
    sc,
    tok,
    thr,
    stage: 0,
    airlocked: tok > thr,
    summaryTok: Math.min(tok, 34),
    log: [],
  };

  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.8) => steps.push({ title, text, dur, snap: snap(state) });

  state.stage = 1;
  state.log.push({ text: `Gate check: ${sc.tool} (${sc.approval})`, cls: sc.outcome === 'deny' ? 'bad' : 'good' });
  push('Stage 1 · Policy & Approval Gate', `Verify tool allow-list & canonical SHA-256 args. Policy decision: ${sc.approval}.`, 1.8);

  state.stage = 2;
  if (sc.outcome === 'deny') {
    state.log.push({ text: 'REFUSED at UNX-SEC / ReDoS guard (CWE-1333)', cls: 'bad' });
    push('Blocked at boundary', 'Disallowed socket/path or untrusted tool is stopped fail-closed before crossing into sandbox or storage.', 2.2);
    return { initial, steps };
  }
  state.log.push({ text: 'UNX-SEC OS sandbox active (net=off, O_RDONLY FD)', cls: 'good' });
  push('Stage 2 · OS Sandbox Execution', 'Linux seccomp-bpf + netns / Windows Low-Integrity AppContainer runs without host credentials.', 1.8);

  state.stage = 3;
  state.log.push({
    text: state.airlocked ? `Airlock intercepted ${tok} tok → ${state.summaryTok}-tok Concept Map` : `Under threshold (${tok} ≤ ${thr}): pass verbatim`,
    cls: 'hot',
  });
  push('Stage 3 · nexus-airlock Interceptor', state.airlocked ? `Raw output (${tok} tok) is archived losslessly to SQLite; model receives only a ${state.summaryTok}-token Concept Map and issues bounded artifact.query slices.` : `Small output (${tok} ≤ ${thr} tok) passes straight through without extra indexing overhead.`, 2.1);

  return { initial, steps };
}

function build(ctx) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const gates = [
    { x: -4.2, name: 'Policy Gate', sub: 'allow-list + SHA-256', col: 'amber' },
    { x: 0, name: 'OS Sandbox', sub: 'seccomp / AppContainer', col: 'violet' },
    { x: 4.2, name: 'Airlock DB', sub: 'Concept Map + SQLite', col: 'cyan' },
  ].map((b) => {
    const mesh = ctx.box(2.6, 2.2, 1.4, b.col, { opacity: 0.45 });
    mesh.position.set(b.x, 0, 0);
    g.add(mesh);
    ctx.label(`g_${b.x}`).set(b.name, b.sub, 'plain').at(b.x, 1.7, 0).show();
    return mesh;
  });
  const ln = ctx.line([[-2.8, 0, 0], [-1.4, 0, 0], [1.4, 0, 0], [2.8, 0, 0]], 'muted', 0.8);
  g.add(ln);
  return { gates };
}

function draw(view, from, to, k, ctx) {
  view.gates.forEach((m, i) => {
    const active = to.stage === i + 1;
    const blocked = to.sc.outcome === 'deny' && (i === 0 || active);
    const col = blocked ? 'red' : i === 0 ? 'amber' : i === 1 ? 'violet' : 'cyan';
    ctx.paint(m, col, { opacity: active ? 0.92 : to.stage > i + 1 ? 0.65 : 0.25, emissive: active ? 0.35 : 0 });
    m.scale.y = active ? lerp(0.96, 1.08, k) : 1;
  });
}

function panel(to) {
  return [
    { kv: [['Scenario', to.sc.label, to.sc.outcome === 'deny' ? 'bad' : 'hot'], ['Payload', `${to.tok} tok`], ['Airlock threshold', `${to.thr} tok`], ['Model sees', to.sc.outcome === 'deny' ? '0 tok (refused)' : `${to.airlocked ? to.summaryTok : to.tok} tok`, to.sc.outcome === 'deny' ? 'bad' : 'good']] },
    { title: 'Guards', formula: 'CWE-250 / SC-39: drop privileges & block sockets\nAirlock: store full raw artifact → return ~30-tok Map' },
    { title: 'Security Log', log: to.log },
  ];
}

export default {
  title: 'OS Sandbox & Airlock Fortress',
  camera: { pos: [0, 1.2, 12], target: [0, 0, 0], fov: 44 },
  legend: [['amber', 'Policy Gate'], ['violet', 'OS Sandbox'], ['cyan', 'Airlock DB'], ['red', 'Blocked Attack']],
  modes: { label: 'Scenario', value: 'readonly_airlock', options: Object.entries(SCENARIOS).map(([id, s]) => ({ id, label: s.label })) },
  params: [
    { id: 'payloadTokens', label: 'Raw tool output', min: 100, max: 4000, step: 100, value: 1400, unit: 'tok' },
    { id: 'threshold', label: 'Airlock threshold', min: 100, max: 800, step: 50, value: 250, unit: 'tok' },
  ],
  simulate,
  build,
  draw,
  panel,
};
