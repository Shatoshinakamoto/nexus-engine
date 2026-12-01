/**
 * File: site/assets/lab/scenes/network-training.js
 * Purpose: Visual Lab scene "Robust aggregation of shared updates". Follows the order of
 *          crates/nexus-runtime/src/aggregate.rs (roadmap NT-04): every .nxu in the inbox goes
 *          through the full verifier (refusals keep their reason code), verified updates are
 *          expanded to their effective delta (alpha/r)·B·A, one update per signing key (newest),
 *          each delta is clipped to the round's median norm, optional trust weights
 *          max(0, cos(update, reference)), then a robust combination (trimmed mean, weighted
 *          median or Multi-Krum), re-factored to rank r, signed and verified again.
 *
 * What is simulated: each update's delta is drawn as a 2-D vector (a projection of a real
 *          weight delta) so the geometry is visible; the arithmetic on those vectors is the
 *          real arithmetic of each step. The updates themselves are example data: honest
 *          peers near one direction, two poisoning peers pointing elsewhere, and three files
 *          the verifier refuses.
 *
 * Security: pure function of its parameters; text via the player's label API.
 * Dependencies: ../core.js
 */

import { THREE, lerp, rng, snap } from '../core.js';

const TRUE = [1.0, 0.35];
const REF = [1.0, 0.22];

function makeUpdates() {
  const R = rng(7);
  const ups = [];
  for (let i = 1; i <= 7; i++) {
    const s = 0.8 + R() * 0.5; const a = (R() - 0.5) * 0.5;
    const c = Math.cos(a); const sn = Math.sin(a);
    ups.push({ id: `u${i}`, signer: `peer-${i}`, v: [(TRUE[0] * c - TRUE[1] * sn) * s, (TRUE[0] * sn + TRUE[1] * c) * s], kind: 'honest', seq: 2 });
  }
  ups.push({ id: 'u8', signer: 'peer-3', v: [0.5, 0.9], kind: 'honest', seq: 1 });
  ups.push({ id: 'x1', signer: 'peer-x1', v: [-1.5, 1.35], kind: 'attack', seq: 1 });
  ups.push({ id: 'x2', signer: 'peer-x2', v: [-1.25, 1.7], kind: 'attack', seq: 1 });
  ups.push({ id: 'r1', signer: 'peer-r1', v: [4.2, -3.6], kind: 'refused', refusal: 'norm_too_large' });
  ups.push({ id: 'r2', signer: 'peer-r2', v: [0.9, -1.4], kind: 'refused', refusal: 'bad_signature' });
  ups.push({ id: 'r3', signer: 'peer-r3', v: [-0.6, -1.2], kind: 'refused', refusal: 'wrong_base' });
  return ups;
}

const norm = (v) => Math.hypot(v[0], v[1]);
const dot = (a, b) => a[0] * b[0] + a[1] * b[1];
const angle = (a, b) => (Math.acos(Math.max(-1, Math.min(1, dot(a, b) / (norm(a) * norm(b) || 1)))) * 180) / Math.PI;

function wmean(vs, ws) { const W = ws.reduce((a, b) => a + b, 0) || 1; return [0, 1].map((d) => vs.reduce((a, v, i) => a + v[d] * ws[i], 0) / W); }
function trimmed(vs, ws, trim) {
  const k = Math.floor(trim * vs.length);
  return [0, 1].map((d) => {
    const idx = vs.map((v, i) => i).sort((a, b) => vs[a][d] - vs[b][d]).slice(k, vs.length - k);
    const W = idx.reduce((a, i) => a + ws[i], 0) || 1;
    return idx.reduce((a, i) => a + vs[i][d] * ws[i], 0) / W;
  });
}
function wmedian(vs, ws) {
  return [0, 1].map((d) => {
    const idx = vs.map((v, i) => i).sort((a, b) => vs[a][d] - vs[b][d]);
    const W = idx.reduce((a, i) => a + ws[i], 0); let c = 0;
    for (const i of idx) { c += ws[i]; if (c >= W / 2) return vs[i][d]; }
    return 0;
  });
}
function krum(vs, ws, f) {
  const n = vs.length; const m = Math.max(1, n - f - 2);
  const score = vs.map((v, i) => vs.map((u, j) => (i === j ? Infinity : (v[0] - u[0]) ** 2 + (v[1] - u[1]) ** 2)).sort((a, b) => a - b).slice(0, m).reduce((a, b) => a + b, 0));
  const keep = vs.map((v, i) => i).sort((a, b) => score[a] - score[b]).slice(0, n - f);
  return { v: wmean(keep.map((i) => vs[i]), keep.map((i) => ws[i])), keep };
}

function simulate(p, mode) {
  const ups = makeUpdates();
  const useRef = !!p.reference;
  const state = { stage: 'inbox', ups: ups.map((u) => ({ id: u.id, signer: u.signer, v: u.v, show: u.v, kind: u.kind, status: 'inbox', w: 1, refusal: u.refusal || '' })), plain: null, result: null, method: mode, ref: useRef ? REF : null, log: [], keep: [] };
  const S = state.ups;
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 2.4) => steps.push({ title, text, dur, snap: snap(state) });
  push('An inbox of untrusted updates', `${S.length} .nxu files from ${new Set(S.map((u) => u.signer)).size} signing keys. Each arrow is one update's weight change, projected to two dimensions; the dashed line is the direction honest peers' data actually points to. Every byte is untrusted until the verifier says otherwise.`, 2.6);
  for (const u of S) if (u.kind === 'refused') { u.status = `refused: ${u.refusal}`; state.log.push({ text: `${u.id}: ${u.refusal}`, cls: 'bad' }); }
  state.stage = 'verify';
  push('1. The full .nxu verifier', 'Files that fail keep their reason code and are never used: r1 changes the weights by more than 5 % of the base norm (norm_too_large), r2\'s Ed25519 signature does not verify (bad_signature), r3 was trained on another base model (wrong_base). Only verified files are expanded to their effective delta (α/r)·B·A, because averaging the A and B factors separately would be wrong.', 2.8);
  const older = S.find((u) => u.id === 'u8'); older.status = 'dropped: same_peer_newer_update';
  state.log.push({ text: 'u8: same_peer_newer_update', cls: 'warn' });
  state.stage = 'signer';
  push('2. One update per signing key', 'peer-3 sent two updates; only the newest counts, so one key cannot vote twice. (Many keys from one person, a Sybil attack, are handled by the trust and robust steps below and by peer scope settings, not by this rule.)', 2.2);
  const live = S.filter((u) => u.status === 'inbox');
  const norms = live.map((u) => norm(u.v)).sort((a, b) => a - b);
  const med = norms.length % 2 ? norms[(norms.length - 1) / 2] : (norms[norms.length / 2 - 1] + norms[norms.length / 2]) / 2;
  for (const u of live) { const n = norm(u.v); if (n > med) u.show = [u.v[0] * med / n, u.v[1] * med / n]; u.status = n > med ? `clipped ×${(med / n).toFixed(2)}` : 'kept'; }
  state.median = med;
  state.plain = wmean(live.map((u) => u.show), live.map(() => 1));
  state.stage = 'clip';
  push('3. Clip to the median norm', `Each update is scaled down to the round's median norm (${med.toFixed(2)} here) if it is longer, so no single update weighs more than a typical one. The orange arrow is what a plain average of the clipped updates would give: the two poisoning updates already pull it ${angle(state.plain, TRUE).toFixed(1)}° off the honest direction.`, 2.8);
  if (useRef) {
    for (const u of live) { const c = dot(u.show, REF) / (norm(u.show) * norm(REF)); u.w = Math.max(0, c); if (u.w === 0) { u.status = 'weight 0: against_trusted_direction'; state.log.push({ text: `${u.id}: against_trusted_direction`, cls: 'warn' }); } }
    state.stage = 'trust';
    push('4. Trust weights from your own reference', 'With --reference (an update you trained on your own trusted data, the violet line), each update is weighted by its cosine similarity to that direction, clipped at 0. Updates pointing away count for nothing. This is the FLTrust idea.', 2.6);
  } else {
    state.stage = 'trust';
    push('4. No reference: equal weights', 'Without --reference every update that survived counts equally, so the robust combination alone has to resist the poisoning peers.', 2);
  }
  const vs = live.map((u) => u.show); const ws = live.map((u) => u.w);
  let res; let text;
  if (mode === 'trimmed') { res = trimmed(vs, ws, 0.2); text = 'Trimmed mean (default): per coordinate, drop the lowest and highest 20 % of values by count, then take the weighted mean of the rest.'; }
  else if (mode === 'median') { res = wmedian(vs, ws); text = 'Weighted median per coordinate: the value where half the weight is on each side. Up to half the weight can be wrong without moving it arbitrarily far.'; }
  else { const kr = krum(vs, ws, 2); res = kr.v; state.keep = kr.keep.map((i) => live[i].id); for (const [i, u] of live.entries()) if (!kr.keep.includes(i)) { u.status = 'krum_outlier'; state.log.push({ text: `${u.id}: krum_outlier`, cls: 'warn' }); } text = 'Multi-Krum with f = 2: score each update by the summed squared distance to its n − f − 2 nearest neighbours, keep the n − f best and average them. It needs at least 2f + 3 updates.'; }
  state.result = res;
  state.stage = 'combine';
  push(`5. Combine robustly: ${mode === 'trimmed' ? 'trimmed mean' : mode === 'median' ? 'median' : 'Multi-Krum'}`, `${text} The green arrow lands ${angle(res, TRUE).toFixed(1)}° from the honest direction, against ${angle(state.plain, TRUE).toFixed(1)}° for the plain average.`, 2.8);
  state.stage = 'sign';
  push('6. Re-factor, sign, verify again', 'The combined ΔW is re-factored to rank r by subspace iteration (12 rounds, fixed seed), A = Qᵀ, B = ΔW·Q with α = r, the relative error reported per target. The new .nxu is signed with this node\'s key and run through the same verifier before it is written. No central server: every node aggregates for itself.', 2.6);
  return { initial, steps };
}

const SC = 3.4;

function build(ctx) {
  const g = new THREE.Group(); ctx.root.add(g);
  g.position.set(-2.2, -0.6, 0);
  g.add(ctx.line([[-7, 0, 0], [11, 0, 0]], 'border', 0.7));
  g.add(ctx.line([[0, -5.5, 0], [0, 7, 0]], 'border', 0.7));
  const t = ctx.line([[0, 0, 0], [TRUE[0] * SC * 3, TRUE[1] * SC * 3, 0]], 'text-2', 0.5); g.add(t);
  ctx.label('true').set('honest direction', '', 'plain').at(TRUE[0] * SC * 2.6, TRUE[1] * SC * 2.6 + 0.4, 0).show();
  const view = { g, arrows: new Map(), extras: {} };
  for (const id of ['u1', 'u2', 'u3', 'u4', 'u5', 'u6', 'u7', 'u8', 'x1', 'x2', 'r1', 'r2', 'r3', 'plain', 'result', 'ref']) {
    const ln = ctx.line([[0, 0, 0], [1, 0, 0]], 'accent', 0.9); ln.frustumCulled = false; g.add(ln);
    const tip = ctx.box(0.22, 0.22, 0.22, 'accent', { emissive: 0.2 }); g.add(tip);
    view.arrows.set(id, { ln, tip });
  }
  return view;
}

function setArrow(a, v, ctx, color, opacity) {
  const arr = a.ln.geometry.attributes.position.array;
  arr.set([0, 0, 0.02, v[0] * SC, v[1] * SC, 0.02]);
  a.ln.geometry.attributes.position.needsUpdate = true;
  // Opacity is rounded so the material caches stay small (one material per colour and 5 % step).
  const op = Math.round(opacity * 20) / 20;
  a.ln.material = ctx.lineMat(color, op);
  a.tip.position.set(v[0] * SC, v[1] * SC, 0.02);
  ctx.paint(a.tip, color, { opacity: op, emissive: 0.25 });
}

function draw(view, from, to, k, ctx) {
  const fm = new Map(from.ups.map((u) => [u.id, u]));
  for (const u of to.ups) {
    const a = view.arrows.get(u.id); const f = fm.get(u.id) || u;
    const v = [lerp(f.show[0], u.show[0], k), lerp(f.show[1], u.show[1], k)];
    const gone = u.status.startsWith('refused') || u.status.startsWith('dropped') || u.status === 'krum_outlier';
    const wasGone = f.status.startsWith('refused') || f.status.startsWith('dropped') || f.status === 'krum_outlier';
    const op = gone ? (wasGone ? 0.15 : lerp(0.9, 0.15, k)) : 0.25 + 0.7 * lerp(f.w, u.w, k);
    const color = u.kind === 'refused' ? (gone ? 'muted' : 'amber') : u.kind === 'attack' ? 'red' : 'accent';
    setArrow(a, v, ctx, gone ? 'muted' : color, op);
    a.ln.visible = true; a.tip.visible = true;
    const cls = gone ? 'plain' : u.kind === 'attack' ? 'bad' : 'plain';
    // Honest arrows are crowded: they share one label (below); the others get their own.
    const own = u.kind !== 'honest';
    const dy = u.id === 'x2' ? 0.75 : u.id === 'x1' ? -0.35 : 0.3;
    ctx.label(`l-${u.id}`).set(u.id, gone ? u.status.replace('refused: ', '').replace('dropped: ', '') : u.w < 1 ? `w ${u.w.toFixed(2)}` : '', cls).at(v[0] * SC * 1.08, v[1] * SC * 1.08 + dy, 0.3).show(own && (!gone || u.kind === 'refused'));
  }
  const honest = to.ups.filter((u) => u.kind === 'honest' && !u.status.startsWith('dropped') && u.status !== 'krum_outlier');
  const hx = honest.reduce((a, u) => a + u.show[0], 0) / honest.length; const hy = honest.reduce((a, u) => a + u.show[1], 0) / honest.length;
  ctx.label('honestL').set(`honest peers (${honest.length})`, 'u1–u7', 'plain').at(hx * SC + 0.4, hy * SC - 1.55, 0.3).show();
  const pl = view.arrows.get('plain');
  pl.ln.visible = pl.tip.visible = !!to.plain;
  if (to.plain) setArrow(pl, to.plain, ctx, 'orange', 0.95);
  ctx.label('plainL').set('plain average', to.plain ? `${angle(to.plain, TRUE).toFixed(1)}° off` : '', 'warn').at(to.plain ? to.plain[0] * SC : 0, to.plain ? to.plain[1] * SC + 0.55 : 0, 0.4).show(!!to.plain);
  const rs = view.arrows.get('result');
  rs.ln.visible = rs.tip.visible = !!to.result;
  if (to.result) { const kk = from.result ? 1 : k; setArrow(rs, [to.result[0] * kk, to.result[1] * kk], ctx, 'green', 1); }
  ctx.label('resL').set('robust result', to.result ? `${angle(to.result, TRUE).toFixed(1)}° off` : '', 'good').at(to.result ? to.result[0] * SC + 2.6 : 0, to.result ? to.result[1] * SC - 0.15 : 0, 0.4).show(!!to.result && (from.result || k > 0.6));
  const rf = view.arrows.get('ref');
  rf.ln.visible = rf.tip.visible = !!to.ref && to.stage !== 'inbox' && ['trust', 'combine', 'sign'].includes(to.stage);
  if (to.ref) setArrow(rf, [to.ref[0] * 1.9, to.ref[1] * 1.9], ctx, 'violet', 0.8);
  ctx.label('refL').set('your reference', '', 'packet').at(REF[0] * SC * 1.9 + 0.6, REF[1] * SC * 1.9 - 0.45, 0.3).show(rf.ln.visible);
  ctx.label('med').set(to.median ? `median norm ${to.median.toFixed(2)}` : '', 'arrows longer than this were shortened', 'plain').at(-3.5, 6.2, 0).show(!!to.median);
}

function panel(to) {
  const out = [
    { kv: [['stage', to.stage, 'hot'], ['method', to.method === 'trimmed' ? 'trimmed mean (20 %)' : to.method === 'median' ? 'weighted median' : 'Multi-Krum, f = 2'], ['reference', to.ref ? 'yes (trust weights)' : 'no (equal weights)'],
      ['plain average', to.plain ? `${angle(to.plain, TRUE).toFixed(1)}° off` : '-', 'warn'], ['robust result', to.result ? `${angle(to.result, TRUE).toFixed(1)}° off` : '-', 'good']] },
    { title: 'Updates', table: { head: ['id', 'signer', 'status'], rows: to.ups.map((u) => ({ cells: [u.id, u.signer, u.status + (u.w < 1 && !u.status.includes('weight 0') ? ` · w ${u.w.toFixed(2)}` : '')], cls: u.status.startsWith('refused') ? 'bad' : u.status.startsWith('dropped') || u.status === 'krum_outlier' || u.status.includes('weight 0') ? 'warn' : u.kind === 'attack' ? 'bad' : '' })) } },
    { title: 'The math (aggregate.rs)', formula: 'ΔWᵢ = (αᵢ / rᵢ) · Bᵢ Aᵢ          (verified only)\nclip:  ΔWᵢ ← ΔWᵢ · min(1, m / ‖ΔWᵢ‖),\n       m = median‖ΔW‖\ntrust: wᵢ = max(0, cos(ΔWᵢ, ΔW_ref))\ntrimmed mean: drop ⌊τn⌋ low + high,\n       weighted mean of the rest\nKrum score: Σ ‖ΔWᵢ − ΔWⱼ‖², n−f−2 nearest' },
  ];
  if (to.log.length) out.push({ title: 'Reason codes', log: to.log });
  return out;
}

export default {
  title: 'Robust aggregation of shared updates',
  camera: { pos: [0, 0.4, 20], target: [0, 0.4, 0], fov: 42 },
  legend: [['accent', 'honest update'], ['red', 'poisoning update'], ['amber', 'refused by the verifier'], ['orange', 'plain average'], ['green', 'robust result'], ['violet', 'your reference']],
  modes: { label: 'Combination', value: 'trimmed', options: [{ id: 'trimmed', label: 'Trimmed mean (default)' }, { id: 'median', label: 'Weighted median' }, { id: 'krum', label: 'Multi-Krum (f = 2)' }] },
  params: [{ id: 'reference', label: 'Use a trusted reference', min: 0, max: 1, value: 1, format: (v) => (v ? 'yes' : 'no') }],
  simulate,
  build,
  draw,
  panel,
};
