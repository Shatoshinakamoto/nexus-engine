/**
 * File: site/assets/lab/scenes/neuro-synaptic.js
 * Purpose: Visual Lab scene "Neuro-Synaptic activation gate". Follows
 *          crates/nexus-runtime/src/neuro_gate.rs and engine.rs run_dense_mlp_block: a dense
 *          SwiGLU block computes h = silu(gate_proj·x) ⊙ (up_proj·x); the gate then keeps
 *          only part of h before down_proj:
 *            block top-K  keep the ceil(keep · blocks) 32-wide blocks with the most energy
 *            block tau    keep blocks with energy ≥ tau · mean block energy (always the strongest)
 *            sdown        keep the largest ceil(sdown · n) elements; down_proj runs on an
 *                         input-major Q8_0 copy that skips the 34-byte blocks of zero inputs
 *          The panel compares the work done with the dense block and the error of the
 *          output against the dense output, computed here on the example numbers.
 *
 * What is simulated: the activations and weights are example numbers drawn from a fixed
 *          seed (heavy-tailed, as SwiGLU intermediates are). The selection rules and the
 *          work count are the code's. Measured perplexity and speed on real models are
 *          quoted in the panel from archived runs, not computed here.
 *
 * Security: pure function of its parameters; text via the player's label API.
 * Dependencies: ../core.js
 */

import { THREE, lerp, rng, snap } from '../core.js';

const N = 256; const BLK = 32; const NB = N / BLK; const OUT = 12;

function data() {
  const R = rng(19);
  const gauss = () => { const u = Math.max(1e-9, R()); const v = R(); return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v); };
  // Heavy-tailed intermediate: most small, a few large; some blocks hotter than others.
  const hot = Array.from({ length: NB }, () => 0.5 + R() * 1.5);
  const h = Array.from({ length: N }, (_, i) => gauss() * Math.abs(gauss()) * 0.35 * hot[Math.floor(i / BLK)]);
  const W = Array.from({ length: OUT }, () => Array.from({ length: N }, () => gauss() * 0.06));
  return { h, W };
}

function select(h, mode, p) {
  const keep = new Array(N).fill(false);
  if (mode === 'off') return keep.fill(true);
  if (mode === 'sdown') {
    const k = Math.ceil(p.keep * N);
    h.map((v, i) => i).sort((a, b) => Math.abs(h[b]) - Math.abs(h[a])).slice(0, k).forEach((i) => { keep[i] = true; });
    return keep;
  }
  const energy = Array.from({ length: NB }, (_, b) => h.slice(b * BLK, (b + 1) * BLK).reduce((a, v) => a + v * v, 0));
  let blocks;
  if (mode === 'keep') blocks = energy.map((e, b) => b).sort((a, b) => energy[b] - energy[a]).slice(0, Math.ceil(p.keep * NB));
  else {
    const mean = energy.reduce((a, b) => a + b, 0) / NB; const tau = p.keep * 4;
    blocks = energy.map((e, b) => b).filter((b) => energy[b] >= tau * mean);
    if (!blocks.length) blocks = [energy.indexOf(Math.max(...energy))];
  }
  for (const b of blocks) for (let i = b * BLK; i < (b + 1) * BLK; i++) keep[i] = true;
  return keep;
}

function simulate(p, mode) {
  const { h, W } = data();
  const keep = select(h, mode, p);
  const y = W.map((row) => row.reduce((a, w, i) => a + w * h[i], 0));
  const yg = W.map((row) => row.reduce((a, w, i) => a + (keep[i] ? w * h[i] : 0), 0));
  const err = Math.sqrt(yg.reduce((a, v, i) => a + (v - y[i]) ** 2, 0) / y.reduce((a, v) => a + v * v, 0));
  const kept = keep.filter(Boolean).length;
  const energyKept = h.reduce((a, v, i) => a + (keep[i] ? v * v : 0), 0) / h.reduce((a, v) => a + v * v, 0);
  const blockKept = Array.from({ length: NB }, (_, b) => keep.slice(b * BLK, (b + 1) * BLK).filter(Boolean).length / BLK);
  const base = { mode, h, keepMask: keep.map((k) => (k ? 1 : 0)), blockKept, kept, energyKept, err, stage: 0, y, yg };
  const steps = [];
  const initial = snap({ ...base, stage: 0 });
  const push = (stage, title, text, dur = 2.4) => steps.push({ title, text, dur, snap: snap({ ...base, stage }) });
  push(1, 'Gate and up projections (dense)', 'For one token the feed-forward block computes gate_proj·x and up_proj·x over the whole hidden vector. The gate does not touch these two projections in the default sparse-down mode (sffn also thins the normalised input).', 2.2);
  push(2, 'The intermediate h = silu(g) ⊙ u', `h has ${N} values here (thousands in a real model). Most are close to zero and a few are large: the bars show |h|, grouped into ${NB} blocks of 32 because quantised weights are stored in 32-wide blocks.`, 2.4);
  const how = mode === 'off' ? 'Gate off: every value goes to down_proj.' : mode === 'sdown' ? `sdown = ${p.keep.toFixed(2)}: keep the ${kept} largest-magnitude values, zero the rest.` : mode === 'keep' ? `Block top-K, keep = ${p.keep.toFixed(2)}: keep the ${Math.ceil(p.keep * NB)} blocks with the most energy (sum of squares).` : `Block threshold, tau = ${(p.keep * 4).toFixed(2)}: keep blocks with energy ≥ tau × mean block energy, always at least the strongest.`;
  push(3, 'The gate chooses', `${how} Kept: ${kept} of ${N} values carrying ${(energyKept * 100).toFixed(1)} % of the energy.`, 2.6);
  push(4, 'down_proj reads only what was kept', mode === 'sdown' ? 'On first use each gated projection is decoded, transposed and re-quantised to Q8_0 in a block-major, input-major layout: for each 32-output block, the 32 weights of every input are contiguous. The kernel skips the 34-byte blocks of zero inputs, so the work follows the kept count; the cost is a second RAM copy of those weights.' : mode === 'off' ? 'The dense kernel reads every weight.' : 'The block-masked kernel reads only the listed 32-wide input blocks of each weight row; with every block listed it is bit-identical to the dense Q8_0 / Q4_0 kernel.', 2.6);
  push(5, 'What it costs in accuracy', `On these example numbers the gated output differs from the dense one by ${(err * 100).toFixed(1)} % (relative L2). On real models the plan measures perplexity instead; the panel quotes the archived runs: block gating cost too much, element-level sdown about +2 % on Qwen2.5 0.5B and +7 % on Phi-4-mini at 0.5.`, 2.8);
  return { initial, steps };
}

const X0 = -9; const BW = 18 / N;

function build(ctx) {
  const g = new THREE.Group(); ctx.root.add(g);
  const view = { g, bars: [], cells: [], blocks: [] };
  const { h } = data();
  const maxh = Math.max(...h.map(Math.abs));
  for (let i = 0; i < N; i++) {
    const v = Math.abs(h[i]) / maxh;
    const b = ctx.box(BW * 0.8, Math.max(0.03, v * 3.2), 0.25, 'accent', { opacity: 0.8, edges: false });
    b.position.set(X0 + i * BW + BW / 2, 1.0 + Math.max(0.03, v * 3.2) / 2, 0); g.add(b); view.bars.push(b);
  }
  for (let b = 0; b < NB; b++) {
    const fr = ctx.box(18 / NB - 0.08, 0.12, 0.4, 'border-strong', { opacity: 0.6 });
    fr.position.set(X0 + (b + 0.5) * (18 / NB), 0.85, 0); g.add(fr); view.blocks.push(fr);
    for (let o = 0; o < OUT; o++) {
      const c = ctx.box(18 / NB - 0.12, 0.26, 0.26, 'violet', { opacity: 0.7, edges: false });
      c.position.set(X0 + (b + 0.5) * (18 / NB), -0.6 - o * 0.3, 0); g.add(c); view.cells.push({ c, b, o });
    }
  }
  const x = ctx.box(18, 0.35, 0.35, 'cyan', { opacity: 0.6 }); x.position.set(0, 6.0, 0); g.add(x); view.x = x;
  ctx.label('xT').set('x (normalised hidden state)', 'gate_proj · x and up_proj · x', 'plain').at(0, 6.75, 0).show();
  ctx.label('hT').set('h = silu(gate) ⊙ up', `${N} values, ${NB} blocks of 32`, 'title').at(-5.5, 4.9, 0).show();
  ctx.label('dT').set('down_proj weights', `${OUT} output rows × ${NB} input blocks`, 'title').at(6.2, -4.9, 0).show();
  const y = ctx.box(4, 0.4, 0.4, 'green', { opacity: 0.7 }); y.position.set(0, -4.9, 0); g.add(y); view.y = y;
  return view;
}

function draw(view, from, to, k, ctx) {
  const st = to.stage;
  view.x.visible = st >= 1;
  view.bars.forEach((b, i) => {
    const show = st >= 2;
    b.visible = show;
    if (!show) return;
    const gated = st >= 3 && !to.keepMask[i];
    const fade = st === 3 && from.stage < 3 ? k : 1;
    ctx.paint(b, gated ? 'border' : 'accent', { opacity: gated ? lerp(0.8, 0.25, fade) : 0.85, edges: false });
  });
  view.blocks.forEach((fr, bi) => ctx.paint(fr, st >= 3 && to.blockKept[bi] > 0 ? 'amber' : 'border-strong', { opacity: st >= 3 && to.blockKept[bi] > 0 ? 0.9 : 0.4 }));
  view.cells.forEach(({ c, b }) => {
    const show = st >= 1;
    c.visible = show;
    if (!show) return;
    const frac = st >= 4 ? to.blockKept[b] : 1;
    const f = st === 4 && from.stage < 4 ? k : 1;
    ctx.paint(c, frac > 0 ? 'violet' : 'border', { opacity: Math.round(lerp(0.75, 0.12 + 0.75 * frac, f) * 20) / 20, edges: false });
  });
  view.y.visible = st >= 4;
  ctx.paint(view.y, st >= 5 && to.err > 0.15 ? 'red' : 'green', { opacity: 0.8 });
  for (let b = 0; b < NB; b++) ctx.label(`bk${b}`).set(st >= 3 ? `${Math.round(to.blockKept[b] * 32)}/32` : `blk ${b}`, '', 'plain').at(X0 + (b + 0.5) * (18 / NB), 0.45, 0.4).show(st >= 2);
  ctx.label('yT').set('down_proj output → residual', st >= 5 ? `error vs dense ${(to.err * 100).toFixed(1)} %` : '', st >= 5 ? (to.err > 0.15 ? 'bad' : 'good') : 'plain').at(0, -5.65, 0).show(st >= 4);
}

const MEASURED = [
  ['Qwen2.5 0.5B', 'off', '19.65', '-'],
  ['Qwen2.5 0.5B', 'block keep 0.75', '31.64', 'no gain'],
  ['Qwen2.5 0.5B', 'sdown 0.5', '20.09', 'proj 1.6-1.7x'],
  ['Phi-4-mini', 'off', '13.79', '-'],
  ['Phi-4-mini', 'sdown 0.5', '14.75', 'token +8 %'],
  ['Phi-4-mini', 'sffn 0.6', '15.89', 'token +15 %'],
  ['Phi-4-mini', 'profile eps 0.05', '14.83', 'mean keep 0.72-0.82'],
];

function panel(to) {
  const work = to.mode === 'off' ? 1 : to.mode === 'sdown' ? to.kept / N : to.blockKept.filter((x) => x > 0).length / NB;
  return [
    { kv: [['mode', to.mode === 'off' ? 'off (dense)' : to.mode === 'sdown' ? 'sdown (element, input-major)' : to.mode === 'keep' ? 'block top-K' : 'block threshold', 'hot'], ['values kept', `${to.kept} of ${N}`], ['energy kept', `${(to.energyKept * 100).toFixed(1)} %`], ['error vs dense', `${(to.err * 100).toFixed(1)} %`, to.err > 0.15 ? 'bad' : 'good']] },
    { title: 'down_proj work', meter: { total: 1, parts: [{ value: work, cls: 'violet' }], left: `${(work * 100).toFixed(0)} % of the dense reads`, right: to.mode === 'sdown' ? '+ a Q8_0 input-major copy in RAM' : '' } },
    { title: 'Measured on real models (archived runs)', table: { head: ['model · mode', 'perplexity', 'speed'], rows: MEASURED.map((r) => ({ cells: [`${r[0]} · ${r[1]}`, r[2], r[3]], cls: r[1] === 'off' ? 'dim' : r[1].startsWith('block') ? 'bad' : '' })) } },
    { title: 'Selection rules (neuro_gate.rs)', formula: 'energy(b) = Σ h_i²  over block b (32 wide)\ntop-K:  keep ⌈keep · blocks⌉ highest\ntau:    keep energy(b) ≥ τ · mean energy\n        (always the strongest block)\nsdown:  keep ⌈s · n⌉ largest |h_i|\nkeep ∈ [0.05, 1],  τ ∈ [0, 4]' },
  ];
}

export default {
  title: 'Neuro-Synaptic activation gate',
  camera: { pos: [-0.6, 0.6, 21], target: [-0.6, 0.4, 0], fov: 42 },
  legend: [['cyan', 'input x'], ['accent', '|h| kept'], ['border', 'zeroed'], ['amber', 'block read'], ['violet', 'down_proj weights read'], ['green', 'output']],
  modes: { label: 'Gate mode', value: 'sdown', options: [{ id: 'off', label: 'Off (dense)' }, { id: 'keep', label: 'Block top-K' }, { id: 'tau', label: 'Block threshold (tau)' }, { id: 'sdown', label: 'Sparse down (sdown)' }] },
  params: [{ id: 'keep', label: 'keep / sdown (tau = 4×)', min: 0.05, max: 1, step: 0.05, value: 0.5, format: (v) => v.toFixed(2) }],
  simulate,
  build,
  draw,
  panel,
};
