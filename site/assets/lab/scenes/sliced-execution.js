/**
 * File: site/assets/lab/scenes/sliced-execution.js
 * Purpose: Visual Lab scene "Layer-sliced execution". It follows the Rubik's Cube
 *          runtime's depth axis (crates/nexus-runtime/src/cube.rs, RCR-1):
 *          plan_layer_slices cuts the layers into contiguous ranges of about equal
 *          weight bytes; cube_begin turns the prompt into a tile of residual vectors;
 *          cube_advance runs the tile through ONE slice (each layer writes its keys
 *          and values into the session's paged KV cache, 16 tokens per page);
 *          cube_finish applies the output norm and LM head. Then decode steps run a
 *          one-token tile through the same slices, reusing the cached keys and values.
 *
 *          The RAM column shows which weight pages are in memory while each slice
 *          runs. In "fits in RAM" (what the engine does today) the file is mapped once
 *          and pages stay cached. "Larger than RAM" shows the PLANNED slice-swept
 *          serving (RCR-7): only a few slices may be resident, so the oldest is
 *          dropped and the next one read from disk.
 *
 * Numbers: Qwen2.5-0.5B-Instruct shape (24 layers, d_model 896, 2 KV heads of 64,
 *          Q8_0 weights, about 15.8 MB per layer). KV is f32 in the engine
 *          (engine.rs KvLayerCache), KV_PAGE_TOKENS = 16.
 *
 * Security: pure function of its parameters; text via the player's label API.
 * Dependencies: ../core.js
 */

import { THREE, bytes, lerp, snap } from '../core.js';

const LAYERS = 24;
const D_MODEL = 896;
const KV_STRIDE = 2 * 64;            // num_kv_heads * head_dim
const LAYER_BYTES = 15.8e6;          // approx. Q8_0 bytes per layer
const PAGE = 16;                     // KV_PAGE_TOKENS
const KV_TOKEN_LAYER = 2 * KV_STRIDE * 4;  // K and V, f32

/** plan_layer_slices: contiguous ranges, cut when the running byte share reaches the target. */
function planLayerSlices(n) {
  const layerBytes = Array.from({ length: LAYERS }, () => LAYER_BYTES);
  const total = layerBytes.reduce((a, b) => a + b, 0);
  const plan = []; let start = 0; let acc = 0;
  for (let i = 0; i < LAYERS; i++) {
    acc += layerBytes[i];
    const made = plan.length;
    const remainingSlices = n - made - 1;
    const remainingLayers = LAYERS - (i + 1);
    const target = (total / n) * (made + 1);
    const mustCut = remainingLayers === remainingSlices;
    const mayCut = remainingLayers >= remainingSlices;
    if (made + 1 < n && mayCut && (mustCut || acc >= target - 1)) {
      plan.push({ index: made, start, end: i + 1, bytes: layerBytes.slice(start, i + 1).reduce((a, b) => a + b, 0) });
      start = i + 1;
    }
  }
  plan.push({ index: plan.length, start, end: LAYERS, bytes: layerBytes.slice(start).reduce((a, b) => a + b, 0) });
  return plan;
}

function simulate(p, mode) {
  const plan = planLayerSlices(p.slices);
  const larger = mode === 'larger';
  const maxResident = larger ? 2 : plan.length;
  const state = {
    plan, slice: -1, tile: 0, tokens: 0, seq: 0, kvLen: Array(LAYERS).fill(0), resident: [], hot: -1,
    diskReads: 0, evicted: [], phase: 'plan', where: 'start', larger, generated: [], log: [],
  };
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.8) => steps.push({ title, text, dur, snap: snap(state) });
  const words = ['Paris', '.'];

  push('Plan the slices', `plan_layer_slices cuts the ${LAYERS} layers into ${plan.length} contiguous slices of about equal weight bytes (${plan.map((s) => `${s.start}–${s.end - 1}`).join(', ')}). It reads only sizes from the manifest; no weight is touched yet.`, 2.4);

  const pass = (tileTokens, label) => {
    state.tile = tileTokens; state.where = 'embed'; state.slice = -1; state.phase = 'begin';
    push(label === 'prefill' ? `cube_begin: ${tileTokens} prompt tokens` : 'cube_begin: one new token',
      label === 'prefill'
        ? `Each prompt token id is looked up in the embedding table and becomes a residual vector of ${D_MODEL} floats. The tile now holds ${tileTokens} × ${D_MODEL} × 4 B = ${bytes(tileTokens * D_MODEL * 4)}. This is all a slice hand-off has to move.`
        : `Decode: the sampled token becomes a one-item tile (${bytes(D_MODEL * 4)} of residual). The keys and values of every earlier token are already in the KV cache, so nothing before it is recomputed.`, 1.8);
    for (const s of plan) {
      state.slice = s.index; state.where = 'slice'; state.phase = 'advance';
      // Weight pages for this slice come into RAM (mapped, or read from disk in the planned larger-than-RAM mode).
      let readText = '';
      if (!state.resident.includes(s.index)) {
        if (state.resident.length >= maxResident) {
          const old = state.resident.shift();
          state.evicted.push(old);
          state.log.push({ text: `drop slice ${old} pages (${bytes(plan[old].bytes)})`, cls: 'warn' });
          readText = ` The RAM limit holds ${maxResident} slices, so slice ${old}'s pages are dropped first.`;
        }
        state.resident.push(s.index);
        state.diskReads += s.bytes;
        state.log.push({ text: `${larger ? 'read' : 'page in'} slice ${s.index} weights ${bytes(s.bytes)}`, cls: 'hot' });
        readText = (larger ? ` Slice ${s.index}'s ${bytes(s.bytes)} of weights are read from disk.` : ` The first touch pages slice ${s.index}'s ${bytes(s.bytes)} of weights in from the mapped file; later passes find them cached.`) + readText;
      } else {
        readText = ` Its ${bytes(s.bytes)} of weights are already in RAM.`;
      }
      for (let l = s.start; l < s.end; l++) state.kvLen[l] = state.seq + tileTokens;
      state.hot = s.index;
      push(`cube_advance: slice ${s.index} (layers ${s.start}–${s.end - 1})`,
        `The tile crosses layers ${s.start} to ${s.end - 1}. In each layer: RMSNorm, attention (the layer writes ${tileTokens} new key/value rows into its own KV pages and reads all ${state.seq + tileTokens}), then the SwiGLU feed-forward block, each added back into the residual.${readText}`, 1.9);
    }
    state.where = 'head'; state.phase = 'finish'; state.slice = -1; state.hot = -1;
    state.seq += tileTokens;
    const w = words[state.generated.length] || '…';
    state.generated.push(w);
    push('cube_finish: output norm + LM head', `After the last slice the final norm and the LM head turn the last item's residual into ${'151,936'} logits, one per vocabulary entry. Sampling picks “${w}”. Cutting the pass into slices changed nothing: the same operations ran on the same values in the same order (tests/cube_slices.rs asserts bit-identical logits).`, 2.2);
  };

  pass(p.prompt, 'prefill');
  pass(1, 'decode');
  state.phase = 'done';
  push('What stays and what moves', `Per session the engine keeps only its KV cache (${bytes(state.kvLen.reduce((a, n) => a + Math.ceil(n / PAGE) * PAGE * KV_TOKEN_LAYER, 0))} in pages here) and a small residual tile; the weights are shared by every session. ${larger ? 'In the planned larger-than-RAM mode, one disk read of a slice serves every session waiting at it, which is where the cube scheduler pays off.' : 'Several sessions can sit at different slices at once; the cube scheduler decides who runs where on each tick.'}`, 3);
  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D */

const X0 = -7.6; const DX = 0.64;
const layerX = (l) => X0 + l * DX + Math.floor(l / 1) * 0;

function build(ctx, p, mode, sim) {
  const g = new THREE.Group(); ctx.root.add(g);
  const plan = sim.initial.plan;
  const view = { g, plates: [], kv: [], tokens: [], weights: [], plan };
  // Embedding table and LM head.
  const emb = ctx.box(0.4, 3.2, 3.2, 'cyan', { opacity: 0.7 }); emb.position.set(X0 - 1.5, 1.6, 0); g.add(emb);
  const head = ctx.box(0.4, 3.2, 3.2, 'orange', { opacity: 0.7 }); head.position.set(layerX(LAYERS - 1) + 1.5, 1.6, 0); g.add(head);
  ctx.label('emb').set('token_embd', 'ids → vectors', 'plain').at(X0 - 1.5, 3.75, 0).show();
  ctx.label('head').set('norm + LM head', 'vector → logits', 'plain').at(layerX(LAYERS - 1) + 1.5, 3.75, 0).show();
  for (let l = 0; l < LAYERS; l++) {
    const pl = ctx.box(0.22, 3.0, 3.0, 'surface-2', { opacity: 0.85 });
    pl.position.set(layerX(l), 1.6, 0);
    g.add(pl);
    view.plates.push(pl);
    view.kv.push([]);
  }
  for (const s of plan) {
    const xm = (layerX(s.start) + layerX(s.end - 1)) / 2;
    ctx.label(`slice-${s.index}`).set(`slice ${s.index}`, `layers ${s.start}–${s.end - 1}`, 'plain').at(xm, 3.75, 0).show();
    const frame = ctx.box(layerX(s.end - 1) - layerX(s.start) + 0.5, 3.4, 3.4, 'accent', { opacity: 0.05, edgeColor: 'accent', edgeOpacity: 0.6 });
    frame.position.set(xm, 1.6, 0); g.add(frame);
    s.frame = frame; s.xm = xm;
  }
  // Token tile: up to 32 small cubes in a 4-wide grid.
  for (let i = 0; i < 32; i++) {
    const c = ctx.box(0.2, 0.2, 0.2, 'violet', { emissive: 0.35, edges: false });
    c.visible = false; g.add(c); view.tokens.push(c);
  }
  // RAM column for weights, on the right.
  const RX = layerX(LAYERS - 1) + 4.4;
  view.rx = RX;
  const ramFrame = ctx.box(2.6, 6.2, 2.0, 'surface', { opacity: 0.1, edgeColor: 'text-2' });
  ramFrame.position.set(RX, 3.1 - 1.0, 0); g.add(ramFrame);
  ctx.label('ram').set('RAM · weights', mode === 'larger' ? 'limit: 2 slices (planned RCR-7)' : 'mapped file, pages cached', 'title').at(RX, 5.9, 0).show();
  const unit = 5.8 / plan.reduce((a, s) => a + s.bytes, 0);
  for (const s of plan) {
    const b = ctx.box(2.3, Math.max(0.1, s.bytes * unit - 0.06), 1.7, 'accent', { opacity: 0.85 });
    b.visible = false; g.add(b);
    view.weights.push({ mesh: b, h: s.bytes * unit });
  }
  view.unit = unit;
  ctx.label('kvtitle').set('KV cache pages', 'one cube = 16 tokens × 1 KiB, per layer', 'title').at(layerX(11.5), -1.75, 0).show();
  return view;
}

function draw(view, from, to, k, ctx) {
  const plan = view.plan;
  // Plates: the running slice glows.
  for (let l = 0; l < LAYERS; l++) {
    const s = plan.find((x) => l >= x.start && l < x.end);
    const hot = to.hot === s.index;
    ctx.paint(view.plates[l], hot ? 'accent' : (s.index % 2 ? 'surface-2' : 'surface'), hot ? { emissive: 0.5 } : { opacity: 0.85 });
  }
  for (const s of plan) ctx.label(`slice-${s.index}`).set(`slice ${s.index}`, `layers ${s.start}–${s.end - 1}${to.hot === s.index ? ' · running' : ''}`, to.hot === s.index ? 'hot' : 'plain');
  // Tile position along the depth axis.
  const xOf = (snapx) => (snapx.where === 'embed' ? X0 - 1.5 : snapx.where === 'head' ? layerX(LAYERS - 1) + 1.5 : snapx.where === 'slice' ? plan[snapx.slice].xm : X0 - 3.6);
  const x = lerp(xOf(from), xOf(to), k);
  const n = to.tile || from.tile;
  view.tokens.forEach((c, i) => {
    c.visible = i < n && to.where !== 'start' && to.phase !== 'plan' && to.phase !== 'done';
    const col = i % 4; const row = Math.floor(i / 4);
    c.position.set(x + (col - 1.5) * 0.26, 4.6 + row * 0.26, 0);
  });
  const tileBytes = n * D_MODEL * 4;
  ctx.label('tile').set(n > 1 ? `tile: ${n} tokens` : 'tile: 1 token', `residual ${bytes(tileBytes)}`, 'packet')
    .at(x, 4.75 + Math.ceil(n / 4) * 0.26, 0).show(to.phase !== 'plan' && to.phase !== 'done');
  // KV pages below each layer.
  for (let l = 0; l < LAYERS; l++) {
    const pagesTo = Math.ceil(to.kvLen[l] / PAGE);
    const pagesFrom = Math.ceil(from.kvLen[l] / PAGE);
    const arr = view.kv[l];
    while (arr.length < pagesTo) {
      const c = ctx.box(0.42, 0.42, 0.42, 'green', { opacity: 0.85 });
      view.g.add(c); arr.push(c);
    }
    arr.forEach((c, j) => {
      const grow = j >= pagesFrom && j < pagesTo;
      c.visible = j < pagesTo;
      const sc = grow ? Math.max(0.05, k) : 1;
      c.scale.setScalar(sc);
      c.position.set(layerX(l), -0.6 - j * 0.5, 0);
      // The last page fills as tokens arrive: brighter while it has room.
      const fill = to.kvLen[l] - j * PAGE;
      ctx.paint(c, fill >= PAGE ? 'green' : 'cyan', { opacity: 0.85 });
    });
  }
  const first = plan[0];
  ctx.label('kvnote').set(`layer 0: ${to.kvLen[0]} tokens`, `${Math.ceil(to.kvLen[0] / PAGE)} page(s) · ${bytes(to.kvLen[0] * KV_TOKEN_LAYER)}`, 'good').at(layerX(first.start) - 0.2, -0.6 - Math.max(1, Math.ceil(to.kvLen[0] / PAGE)) * 0.5 - 0.3, 0).show(to.kvLen[0] > 0);
  // Weights in RAM.
  let y = -0.9;
  const resident = to.resident;
  view.weights.forEach((w, i) => {
    const inTo = resident.includes(i);
    const inFrom = from.resident.includes(i);
    w.mesh.visible = inTo || inFrom;
    if (!w.mesh.visible) { ctx.label(`w-${i}`).show(false); return; }
    const sc = inTo && !inFrom ? k : !inTo && inFrom ? 1 - k : 1;
    w.mesh.scale.set(1, Math.max(0.02, sc), 1);
    const h = w.h * Math.max(0.02, sc);
    w.mesh.position.set(view.rx, y + h / 2, 0);
    ctx.paint(w.mesh, to.hot === i ? 'accent' : 'violet', { opacity: to.hot === i ? 0.95 : 0.55, emissive: to.hot === i ? 0.4 : 0 });
    ctx.label(`w-${i}`).set(`slice ${i} weights`, `${bytes(plan[i].bytes)}${to.hot === i ? ' · being read' : ' · cached'}`, to.hot === i ? 'hot' : 'plain').at(view.rx + 2.3, y + h / 2, 0).show(sc > 0.4);
    y += h;
  });
  ctx.label('gen').set(to.generated.length ? `output: ${to.generated.join(' ')}` : 'prompt: “The capital of France is”', '', 'title').at(layerX(5), 6.6, 0).show();
}

function panel(to) {
  const plan = to.plan;
  const kvBytes = to.kvLen.reduce((a, n) => a + Math.ceil(n / PAGE) * PAGE * KV_TOKEN_LAYER, 0);
  const resident = to.resident.reduce((a, i) => a + plan[i].bytes, 0);
  const total = plan.reduce((a, s) => a + s.bytes, 0);
  return [
    { title: to.larger ? 'Weights in RAM (limit 2 slices)' : 'Weights in RAM (mapped file)', meter: {
      total, parts: [{ value: resident, cls: 'violet' }], marks: to.larger ? [{ value: 2 * plan[0].bytes, cls: 'mark' }] : [],
      left: `resident ${bytes(resident)}`, right: `model ${bytes(total)}`,
    } },
    { kv: [
      ['running', to.hot >= 0 ? `slice ${to.hot} (layers ${plan[to.hot].start}–${plan[to.hot].end - 1})` : to.phase, 'hot'],
      ['tile', `${to.tile} token(s) · ${bytes(to.tile * D_MODEL * 4)}`],
      ['tokens in context', String(to.seq + (to.phase === 'advance' ? to.tile : 0))],
      ['KV cache (this session)', bytes(kvBytes), 'good'],
      ['weights read so far', bytes(to.diskReads)],
      ['slices dropped', String(to.evicted.length), to.evicted.length ? 'warn' : ''],
    ] },
    { title: 'Slice plan (plan_layer_slices)', table: { head: ['slice', 'layers', 'weights'], rows: plan.map((s) => ({ cells: [String(s.index), `${s.start}–${s.end - 1}`, bytes(s.bytes)], cls: to.hot === s.index ? 'hot' : to.resident.includes(s.index) ? '' : 'dim' })) } },
    { title: 'Sizes', formula: `residual   = tokens × ${D_MODEL} × 4 B\nKV / token / layer = 2 × ${KV_STRIDE} × 4 B = 1 KiB\nKV pages / layer   = ⌈tokens / 16⌉\nslice target bytes = total / slices` },
    { title: 'Memory events', log: to.log.length ? to.log : [{ text: 'none yet', cls: '' }] },
    { note: 'Shape of Qwen2.5-0.5B-Instruct (Q8_0); weight sizes are approximate. The larger-than-RAM mode is the planned RCR-7 behaviour, not shipped code.' },
  ];
}

export default {
  title: 'Layer-sliced execution',
  camera: { pos: [2.2, 7.5, 25.5], target: [2.0, 1.4, 0], fov: 40 },
  legend: [['accent', 'slice running now'], ['violet', 'token tile (residual stream)'], ['green', 'full KV page (16 tokens)'], ['cyan', 'KV page still filling'], ['orange', 'LM head']],
  modes: { label: 'Memory', value: 'fits', options: [{ id: 'fits', label: 'Model fits in RAM (today)' }, { id: 'larger', label: 'Larger than RAM (planned RCR-7)' }] },
  params: [
    { id: 'slices', label: 'Slices', min: 2, max: 8, value: 4 },
    { id: 'prompt', label: 'Prompt tokens', min: 4, max: 32, value: 12 },
  ],
  simulate,
  build,
  draw,
  panel,
};
