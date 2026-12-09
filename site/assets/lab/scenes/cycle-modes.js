/**
 * File: site/assets/lab/scenes/cycle-modes.js
 * Purpose: Structural Visual Lab scene for "Universal 4-Cycle × Low–Ultra Auto-Modes".
 *          Traces the 16-cell (M1..M4 × Low/Medium/High/Ultra) matrix across execution
 *          planes: Cycle 1 (Low-RAM Streamer), Cycle 2 (Sliced Cohort Engine),
 *          Cycle 3 (Sub-Slice Fusion Core), and Cycle 4 (Fourth Mode Full Capability).
 *
 * Security: Pure deterministic simulation of clamped slider inputs; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap, bytes } from '../core.js';

const CYCLES = [
  { id: 'c1', code: 'M1', name: 'Low-RAM Streamer', color: 'cyan', diskMb: 2800 },
  { id: 'c2', code: 'M2', name: 'Sliced Cohort Engine', color: 'green', diskMb: 3400 },
  { id: 'c3', code: 'M3', name: 'Sub-Slice Fusion Core', color: 'amber', diskMb: 4100 },
  { id: 'c4', code: 'M4', name: 'Fourth Mode Evidential', color: 'violet', diskMb: 4800 },
];

const TIERS = [
  { id: 'low', label: 'Low', conc: 1, kvQuant: 'Q4_0', ctx: 2048, mult: 0.45 },
  { id: 'medium', label: 'Medium', conc: 2, kvQuant: 'Q8_0', ctx: 4096, mult: 0.65 },
  { id: 'high', label: 'High', conc: 4, kvQuant: 'F16', ctx: 8192, mult: 0.85 },
  { id: 'ultra', label: 'Ultra', conc: 8, kvQuant: 'F16', ctx: 16384, mult: 1.0 },
];

function cellMetrics(cIdx, tIdx, ramLimitGb) {
  const c = CYCLES[cIdx];
  const t = TIERS[tIdx];
  const ramMb = Math.round((cIdx === 0 ? 900 : 1400 + cIdx * 750) * (0.65 + t.mult * 0.55));
  const fits = ramMb <= ramLimitGb * 1024;
  const tokSec = +(12 + t.conc * 3.4 - (fits ? 0 : 8)).toFixed(1);
  return { ramMb, fits, tokSec };
}

function simulate(p, mode) {
  const tIdx = TIERS.findIndex((t) => t.id === mode);
  const tierIdx = tIdx >= 0 ? tIdx : 1;
  const ramGb = clamp(p.ramGb ?? 16, 4, 64);
  const activeTier = TIERS[tierIdx];

  const cells = [];
  for (let c = 0; c < 4; c++) {
    for (let t = 0; t < 4; t++) {
      cells.push({
        c,
        t,
        ...cellMetrics(c, t, ramGb),
        selected: false,
      });
    }
  }

  const state = {
    mode: activeTier.id,
    tierLabel: activeTier.label,
    ramGb,
    curCycle: -1,
    winner: -1,
    cells,
    log: [],
  };

  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.8) => steps.push({ title, text, dur, snap: snap(state) });

  push(
    'Inspect the 16-cell matrix',
    `Hardware budget: ${ramGb} GiB host RAM · target quality tier "${activeTier.label}" (${activeTier.conc} concurrent slot(s), KV=${activeTier.kvQuant}, ctx=${activeTier.ctx}).`,
    2.2,
  );

  let bestIdx = 0;
  for (let c = 0; c < 4; c++) {
    state.curCycle = c;
    const idx = c * 4 + tierIdx;
    const m = state.cells[idx];
    m.selected = true;
    if (m.fits) bestIdx = c;
    state.log.push({
      text: `${CYCLES[c].code} × ${activeTier.label}: ${bytes(m.ramMb * 1048576)} · ${m.fits ? 'FITS' : 'OVER BUDGET'}`,
      cls: m.fits ? 'good' : 'bad',
    });
    push(
      `Probe ${CYCLES[c].code}: ${CYCLES[c].name}`,
      `${CYCLES[c].name} at ${activeTier.label} estimates ${bytes(m.ramMb * 1048576)} working set and ${m.tokSec} tok/s. ${m.fits ? 'Eligible under the host RAM budget.' : 'Exceeds host RAM budget — fails closed back to lower cycle.'}`,
      1.7,
    );
  }

  state.curCycle = -1;
  state.winner = bestIdx;
  const winCell = state.cells[bestIdx * 4 + tierIdx];
  state.log.push({
    text: `Selected ${CYCLES[bestIdx].code} (${activeTier.label}): ${winCell.tokSec} tok/s`,
    cls: 'hot',
  });
  push(
    `Selected ${CYCLES[bestIdx].code} · ${CYCLES[bestIdx].name}`,
    `Auto-tuner selects ${CYCLES[bestIdx].code} × ${activeTier.label} (${bytes(winCell.ramMb * 1048576)}, KV ${activeTier.kvQuant}) cleanly inside the ${ramGb} GiB ceiling.`,
    2.4,
  );

  return { initial, steps };
}

function build(ctx, p, mode, sim) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const grid = [];
  for (let c = 0; c < 4; c++) {
    const col = [];
    for (let t = 0; t < 4; t++) {
      const m = sim.initial.cells[c * 4 + t];
      const h = 0.5 + (m.tokSec / 40) * 1.4;
      const box = ctx.box(1.5, h, 1.5, CYCLES[c].color, { opacity: 0.35 });
      const x = (t - 1.5) * 2.3;
      const z = (c - 1.5) * 2.3;
      box.position.set(x, h / 2 - 1.2, z);
      g.add(box);
      col.push({ box, x, z, h });
    }
    grid.push(col);
  }
  ctx.label('hdr').set('4 Cycles × 4 Quality Tiers', 'Auto-Configurator Lattice', 'title').at(0, 3.3, -2.5).show();
  CYCLES.forEach((cy, c) => {
    ctx.label(`c${c}`).set(cy.code, cy.name, 'plain').at(-5.2, -0.5, (c - 1.5) * 2.3).show();
  });
  TIERS.forEach((tr, t) => {
    ctx.label(`t${t}`).set(tr.label, `${tr.kvQuant}`, 'plain').at((t - 1.5) * 2.3, -1.6, 5.1).show();
  });
  return { grid };
}

function draw(view, from, to, k, ctx) {
  const tierIdx = TIERS.findIndex((t) => t.id === to.mode);
  for (let c = 0; c < 4; c++) {
    for (let t = 0; t < 4; t++) {
      const cell = to.cells[c * 4 + t];
      const item = view.grid[c][t];
      const active = c === to.curCycle && t === tierIdx;
      const isWin = c === to.winner && t === tierIdx;
      const col = !cell.fits ? 'red' : isWin ? 'green' : CYCLES[c].color;
      const op = active || isWin ? 0.94 : t === tierIdx ? 0.62 : 0.2;
      ctx.paint(item.box, col, { opacity: op, emissive: active || isWin ? 0.35 : 0 });
      item.box.scale.y = isWin ? lerp(1, 1.18, k) : 1;
      ctx.label(`cell_${c}_${t}`)
        .set(`${bytes(cell.ramMb * 1048576)}`, cell.fits ? `${cell.tokSec} t/s` : 'over RAM', isWin ? 'good' : active ? 'hot' : !cell.fits ? 'bad' : 'plain')
        .at(item.x, item.h - 0.7, item.z)
        .show(t === tierIdx);
    }
  }
}

function panel(to) {
  const tierIdx = TIERS.findIndex((t) => t.id === to.mode);
  const rows = CYCLES.map((cy, c) => {
    const cell = to.cells[c * 4 + tierIdx];
    return {
      cells: [cy.code, bytes(cell.ramMb * 1048576), `${cell.tokSec} t/s`, c === to.winner ? 'selected' : cell.fits ? 'fits' : 'over cap'],
      cls: c === to.winner ? 'good' : c === to.curCycle ? 'hot' : !cell.fits ? 'bad' : '',
    };
  });
  return [
    { kv: [['Quality tier', to.tierLabel, 'hot'], ['Host RAM cap', `${to.ramGb} GiB`], ['Selected cycle', to.winner >= 0 ? CYCLES[to.winner].code : 'scanning…', to.winner >= 0 ? 'good' : '']] },
    { title: 'Cycle probes', table: { head: ['cycle', 'RAM est', 'speed', 'verdict'], rows } },
    { title: 'Trace', log: to.log },
    { title: 'Rules', formula: 'fits(M_c, T) ⇔ RAM_est(M_c, T) ≤ host_RAM_cap\nPrefer highest capability cycle that fits cleanly' },
  ];
}

export default {
  title: '4-Cycle × Quality Tier Matrix',
  camera: { pos: [7.5, 5.5, 10.5], target: [0, -0.4, 0], fov: 44 },
  legend: [['cyan', 'M1 Low-RAM'], ['green', 'M2 Cohort'], ['amber', 'M3 Fusion'], ['violet', 'M4 Fourth'], ['red', 'over RAM']],
  modes: { label: 'Quality tier', value: 'medium', options: TIERS.map((t) => ({ id: t.id, label: `${t.label} (${t.kvQuant})` })) },
  params: [
    { id: 'ramGb', label: 'Host RAM budget', min: 4, max: 64, step: 4, value: 16, unit: 'GiB' },
  ],
  simulate,
  build,
  draw,
  panel,
};
