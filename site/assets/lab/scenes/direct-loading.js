/**
 * File: site/assets/lab/scenes/direct-loading.js
 * Purpose: Visual Lab scene "Direct loading of GGUF, safetensors, Ollama and LM Studio
 *          models" (roadmap NFL-1). It follows crates/nexus-ollama/src/direct.rs and
 *          crates/nexus-runtime/src/direct_load.rs: the header is parsed with bounds
 *          checks, the architecture is classified, and the compiler's own per-tensor loop
 *          writes into a TensorSink. Tensors already in a type the engine runs (F32, F16,
 *          Q8_0, Q4_0) become zero-copy views of the read-only mapped file; other types
 *          (K-quants, BF16, IQ4, MXFP4 …) are decoded once and re-encoded into RAM
 *          (Q8_0 by default, or Q4_0 / F16), with an optional cap checked before every
 *          allocation; IQ1–IQ3 and FP8 are refused. The result is a region-backed
 *          NexusFile (mapped files + RAM buffers) that the engine runs unchanged.
 *
 * What is example data: the tensor mix of each example file (a 0.5B-class model drawn
 *          as embedding, 6 groups of 4 layers and the output head). Bytes per weight are
 *          the block sizes of each type: Q8_0 34/32, Q4_0 18/32, Q4_K 144/256,
 *          Q6_K 210/256, F16/BF16 2, F32 4.
 *
 * Security: pure function of its parameters; text via the player's label API.
 * Dependencies: ../core.js
 */

import { THREE, bytes, lerp, snap } from '../core.js';

const BPW = { F32: 4, F16: 2, BF16: 2, Q8_0: 34 / 32, Q4_0: 18 / 32, Q4_K: 144 / 256, Q6_K: 210 / 256, IQ2_XXS: 2.06 / 8 };
const NATIVE = new Set(['F32', 'F16', 'Q8_0', 'Q4_0']);
const REFUSED = new Set(['IQ2_XXS']);
const TARGETS = ['Q8_0', 'Q4_0', 'F16'];
const COLOR = { F32: 'muted', F16: 'cyan', BF16: 'orange', Q8_0: 'accent', Q4_0: 'green', Q4_K: 'violet', Q6_K: 'amber', IQ2_XXS: 'red' };

const EMB = 136e6; const LAYER4 = 59.6e6; const HEAD = 0; // tied output head in this family
/** Example files. groups: [name, params, dtype, shard]. */
const FILES = {
  q8: { title: 'qwen2.5-0.5b-instruct-q8_0.gguf', source: 'a GGUF file in the models folder', groups: [['token_embd', EMB, 'Q8_0'], ...[0, 1, 2, 3, 4, 5].map((i) => [`blk.${i * 4}-${i * 4 + 3}`, LAYER4, 'Q8_0']), ['norms', 0.4e6, 'F32']] },
  q4km: { title: 'ollama:qwen2.5:0.5b (Q4_K_M blob)', source: 'an installed Ollama model: blob + template + stop words', groups: [['token_embd', EMB, 'Q8_0'], ...[0, 1, 2, 3, 4, 5].map((i) => [`blk.${i * 4}-${i * 4 + 3}`, LAYER4, i % 2 ? 'Q4_K' : 'Q6_K']), ['norms', 0.4e6, 'F32']] },
  split: { title: 'model-0000{1..3}-of-00003.gguf (Q4_0)', source: 'a split GGUF set, opened from any shard', groups: [['token_embd', EMB, 'Q4_0', 0], ...[0, 1, 2, 3, 4, 5].map((i) => [`blk.${i * 4}-${i * 4 + 3}`, LAYER4, 'Q4_0', i < 2 ? 0 : i < 4 ? 1 : 2]), ['norms', 0.4e6, 'F32', 2]] },
  bf16: { title: 'SmolLM2-style safetensors folder (BF16)', source: 'a Hugging Face folder: config.json + *.safetensors + tokenizer.json', groups: [['embed_tokens', EMB, 'BF16'], ...[0, 1, 2, 3, 4, 5].map((i) => [`layers.${i * 4}-${i * 4 + 3}`, LAYER4, 'BF16']), ['norms', 0.4e6, 'F32']] },
  iq2: { title: 'model-IQ2_XXS.gguf', source: 'a GGUF file using an IQ2 codebook type', groups: [['token_embd', EMB, 'Q4_K'], ...[0, 1, 2, 3, 4, 5].map((i) => [`blk.${i * 4}-${i * 4 + 3}`, LAYER4, 'IQ2_XXS']), ['norms', 0.4e6, 'F32']] },
};
void HEAD;

function simulate(p, mode) {
  const file = FILES[mode];
  const target = TARGETS[p.target];
  const cap = p.cap ? p.cap * 1024 * 1024 : Infinity;
  const groups = file.groups.map(([name, params, dtype, shard = 0]) => ({ name, params, dtype, shard, srcBytes: params * BPW[dtype], state: 'pending', ramBytes: 0 }));
  const state = { mode, title: file.title, target, cap: p.cap ? cap : 0, groups: [], cur: -1, ram: 0, mapped: 0, status: 'parsing', msg: '', shards: Math.max(...groups.map((g) => g.shard)) + 1, log: [] };
  const sync = () => { state.groups = groups.map((g) => ({ name: g.name, dtype: g.dtype, shard: g.shard, src: g.srcBytes, state: g.state, ram: g.ramBytes, params: g.params })); };
  sync();
  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.8) => { sync(); steps.push({ title, text, dur, snap: snap(state) }); };
  push('Open the file where it is', `${file.title}: ${file.source}. No conversion to .nxm and no Ollama or llama.cpp process: the runtime maps the file read-only and parses its header with bounds checks${state.shards > 1 ? `. All ${state.shards} shards must exist side by side, each declaring its split.no and the same split.count; each shard is mapped as its own region` : ''}. The mapped length must equal the parsed length (a file that changed in between is refused).`, 2.6);
  state.status = 'loading';
  push('Classify the architecture', 'The same classifier the converter uses names the family (here a Qwen2-style decoder). A family the converter refuses is refused here with the same reason, so a direct model never runs as garbage.', 2);
  for (let i = 0; i < groups.length; i++) {
    const g = groups[i];
    state.cur = i;
    if (REFUSED.has(g.dtype)) {
      g.state = 'refused';
      state.status = 'refused';
      state.msg = `tensor type ${g.dtype} is not supported yet (IQ1–IQ3 need the codebook tables, roadmap NFL-2b)`;
      state.log.push({ text: `${g.name}: ${g.dtype} refused`, cls: 'bad' });
      push(`${g.name}: ${g.dtype}, refused`, `${g.dtype} packs weights against a codebook grid NEXUS does not have yet, so there is no correct way to decode it. The whole load stops with a message naming the type; nothing half-loaded is kept. Convert the model elsewhere to a supported type, or wait for NFL-2b.`, 2.4);
      state.cur = -1;
      push('Load refused', 'Refusing is the safe outcome: a model with undecodable layers would produce nonsense, not an error.', 1.8);
      return { initial, steps };
    }
    if (NATIVE.has(g.dtype)) {
      g.state = 'zero-copy';
      state.mapped += g.srcBytes;
      state.log.push({ text: `${g.name}: ${g.dtype} zero-copy`, cls: 'good' });
      push(`${g.name}: ${g.dtype}, zero-copy`, `${g.dtype} is a type the engine's kernels run directly, so the sink records a view (offset, length) into the mapped${state.shards > 1 ? ` shard ${g.shard + 1}` : ''} file: ${bytes(g.srcBytes)} used in place, nothing copied. The range is checked when it is recorded, when the NexusFile is built and on every read.`, 1.6);
      continue;
    }
    const need = g.params * BPW[target];
    if (state.ram + need > cap) {
      g.state = 'over cap';
      state.status = 'refused';
      state.msg = `loading this model directly needs more than ${Math.round(cap / 1048576)} MiB of RAM for transcoded tensors`;
      state.log.push({ text: `${g.name}: over the RAM cap`, cls: 'bad' });
      push(`${g.name}: over the RAM cap`, `Transcoding ${g.name} to ${target} needs ${bytes(need)} more, which would pass the cap of ${bytes(cap)} (checked before each allocation). The load is refused with that message: raise max_transcoded_mb, choose q4_0, or convert the model.`, 2.4);
      state.cur = -1;
      return { initial, steps };
    }
    g.state = `→ ${target}`;
    g.ramBytes = need;
    state.ram += need;
    state.log.push({ text: `${g.name}: ${g.dtype} → ${target} in RAM`, cls: 'hot' });
    push(`${g.name}: ${g.dtype}, transcode once`, `The engine has no ${g.dtype} kernel yet (NFL-2 adds Q4_K, Q6_K and BF16), so the loader decodes these ${(g.params / 1e6).toFixed(1)} M weights once and re-encodes them as ${target} into a RAM buffer: ${bytes(g.srcBytes)} in the file becomes ${bytes(need)} in RAM. This costs load time (about 3.5 s for a 0.5B Q4_K_M model on the cloud test machine).`, 1.8);
  }
  state.cur = -1; state.status = 'built';
  push('A region-backed NexusFile', `NexusFile::from_direct_parts builds one virtual payload over ${state.shards > 1 ? `${state.shards} mapped shards` : 'the mapped file'}${state.ram ? ' and the RAM buffers' : ''}. tensor_bytes keeps its signature, so the engine, sweeps, batching, the LoRA trainer and GPU offload work unchanged. Mapped in place: ${bytes(state.mapped)}; transcoded RAM: ${bytes(state.ram)}.`, 2.6);
  state.status = 'running';
  push('The native engine runs it', 'Same tensor names, shapes, layer graph, tokenizer, chat template and stop words as a converted file (tested: with zero-copy off the bytes equal the compiled file). Direct models are listed with "format": "gguf-direct", "ollama-direct" and so on.', 2.2);
  return { initial, steps };
}

const X0 = -10; const XW = 18;

function build(ctx, p, mode, sim) {
  const g = new THREE.Group(); ctx.root.add(g);
  const groups = sim.initial.groups;
  const total = groups.reduce((a, x) => a + x.src, 0);
  const shardCount = sim.initial.shards;
  const view = { g, src: [], virt: [], ram: [], links: [] };
  let x = X0; let lastShard = 0;
  groups.forEach((gr, i) => {
    if (gr.shard !== lastShard) { x += 0.5; lastShard = gr.shard; }
    const w = Math.max(0.35, (gr.src / total) * XW);
    const b = ctx.box(w - 0.05, 0.9, 0.9, COLOR[gr.dtype], { opacity: 0.8 });
    b.position.set(x + w / 2, 3.0, 0); g.add(b);
    const v = ctx.box(w - 0.05, 0.6, 0.6, COLOR[gr.dtype], { opacity: 0.15 });
    v.position.set(x + w / 2, 0.2, 0); g.add(v);
    const r = ctx.box(w - 0.05, 0.9, 0.9, 'accent', { opacity: 0.85 });
    r.position.set(x + w / 2, -2.8, 0); r.visible = false; g.add(r);
    const ln = ctx.line([[x + w / 2, 2.55, 0], [x + w / 2, 0.5, 0]], 'green', 0.9); ln.visible = false; ln.frustumCulled = false; g.add(ln);
    const ln2 = ctx.line([[x + w / 2, -0.1, 0], [x + w / 2, -2.35, 0]], 'amber', 0.9); ln2.visible = false; ln2.frustumCulled = false; g.add(ln2);
    view.src.push({ b, cx: x + w / 2, w }); view.virt.push(v); view.ram.push(r); view.links.push([ln, ln2]);
    x += w;
  });
  view.xEnd = x;
  const ramBox = ctx.box(XW + 1.4, 1.6, 1.6, 'amber', { opacity: 0.05, edgeColor: 'amber' }); ramBox.position.set(X0 + (x - X0) / 2, -2.8, 0); g.add(ramBox);
  const engine = ctx.box(2.4, 2.4, 2.4, 'violet', { opacity: 0.5 }); engine.position.set(x + 2.6, 0.2, 0); g.add(engine); view.engine = engine;
  ctx.label('srcT').set(shardCount > 1 ? `${shardCount} shard files, mapped read-only` : 'source file, mapped read-only', '', 'title').at(X0 + 3.2, 4.25, 0).show();
  ctx.label('virtT').set('NexusFile virtual payload (regions)', '', 'title').at(X0 + 3.6, 1.05, 0).show();
  ctx.label('ramT').set('RAM buffers (transcoded)', '', 'title').at(X0 + 2.8, -1.65, 0).show();
  ctx.label('eng').set('native engine', 'from_direct_file', 'packet').at(x + 2.6, -1.6, 0).show();
  return view;
}

function draw(view, from, to, k, ctx) {
  to.groups.forEach((gr, i) => {
    const s = view.src[i];
    const active = to.cur === i;
    const done = gr.state !== 'pending';
    const bad = gr.state === 'refused' || gr.state === 'over cap';
    ctx.paint(s.b, bad ? 'red' : COLOR[gr.dtype], { opacity: done || active ? 0.95 : 0.5, emissive: active ? 0.4 : 0 });
    const zc = gr.state === 'zero-copy';
    const tc = gr.state.startsWith('→');
    const wasDone = from.groups[i] && from.groups[i].state !== 'pending';
    const appear = wasDone ? 1 : (active ? k : done ? 1 : 0);
    ctx.paint(view.virt[i], tc ? 'accent' : COLOR[gr.dtype], { opacity: done && !bad ? 0.15 + 0.7 * appear : 0.12 });
    view.links[i][0].visible = zc && appear > 0.05;
    view.links[i][1].visible = tc && appear > 0.05;
    const r = view.ram[i];
    r.visible = tc;
    if (tc) {
      r.scale.y = Math.max(0.05, appear);
      ctx.paint(r, to.target === 'Q4_0' ? 'green' : to.target === 'F16' ? 'cyan' : 'accent', { opacity: 0.85 });
    }
    const up = i % 2 === 0;
    ctx.label(`g${i}`).set(gr.name, `${gr.dtype} · ${bytes(gr.src)}`, active ? (bad ? 'bad' : 'hot') : 'plain').at(s.cx, up ? 4.05 : 1.95, 0.6).show();
    ctx.label(`r${i}`).set(tc ? `${to.target}` : '', tc ? bytes(gr.ram) : '', 'plain').at(s.cx, -3.95, 0.6).show(tc && appear > 0.5);
  });
  const run = to.status === 'running' || to.status === 'built';
  ctx.paint(view.engine, to.status === 'refused' ? 'red' : 'violet', { opacity: run ? 0.85 : 0.3, emissive: to.status === 'running' ? 0.4 * (0.6 + 0.4 * Math.sin(k * Math.PI * 4)) : 0 });
  view.engine.rotation.y = to.status === 'running' ? lerp(0, Math.PI / 2, k) : 0;
  ctx.label('msg').set(to.status === 'refused' ? 'refused' : '', to.msg, 'bad').at(view.xEnd - 5, 5.6, 0).show(to.status === 'refused');
}

function panel(to) {
  const srcTotal = to.groups.reduce((a, g) => a + g.src, 0);
  const out = [
    { kv: [['model', to.title, 'hot'], ['transcode target', to.target], ['RAM cap', to.cap ? bytes(to.cap) : 'none'], ['status', to.status, to.status === 'refused' ? 'bad' : to.status === 'running' ? 'good' : '']] },
    { title: 'Memory', meter: { total: Math.max(srcTotal, to.mapped + to.ram, to.cap || 0) * 1.05, parts: [{ value: to.mapped, cls: 'green' }, { value: to.ram, cls: 'violet' }], marks: to.cap ? [{ value: to.cap, cls: 'mark' }] : [], left: `in place ${bytes(to.mapped)} · RAM ${bytes(to.ram)}`, right: `file ${bytes(srcTotal)}` } },
    { title: 'Tensors', table: { head: ['tensors', 'type', 'how'], rows: to.groups.map((g, i) => ({ cells: [g.name, g.dtype, g.state], cls: g.state === 'refused' || g.state === 'over cap' ? 'bad' : i === to.cur ? 'hot' : g.state === 'pending' ? 'dim' : '' })) } },
    { title: 'Rules (direct.rs)', formula: 'F32 · F16 · Q8_0 · Q4_0  → zero-copy view\nK-quants · BF16 · IQ4 · MXFP4 → decode once,\n   re-encode Q8_0 | Q4_0 | F16 into RAM\nIQ1–IQ3 · FP8 · GPTQ · AWQ → refused\nRAM_transcoded + next ≤ cap, else refuse\nbytes/weight: Q8_0 1.0625 · Q4_0 0.5625\n  Q4_K 0.5625 · Q6_K 0.8203 · F16 2' },
  ];
  if (to.msg) out.splice(1, 0, { note: to.msg });
  return out;
}

export default {
  title: 'Direct loading of foreign model files',
  camera: { pos: [0.6, 2.5, 23], target: [0.6, 0.4, 0], fov: 42 },
  legend: [['accent', 'Q8_0'], ['green', 'Q4_0'], ['violet', 'Q4_K'], ['amber', 'Q6_K'], ['orange', 'BF16'], ['cyan', 'F16'], ['muted', 'F32'], ['red', 'refused']],
  modes: { label: 'Model file', value: 'q8', options: [
    { id: 'q8', label: 'GGUF Q8_0 (all zero-copy)' },
    { id: 'q4km', label: 'Ollama Q4_K_M (transcoded)' },
    { id: 'split', label: 'Split GGUF set, Q4_0' },
    { id: 'bf16', label: 'safetensors BF16 folder' },
    { id: 'iq2', label: 'GGUF IQ2_XXS (refused)' },
  ] },
  params: [
    { id: 'target', label: 'Transcode to', min: 0, max: 2, value: 0, format: (v) => TARGETS[v].toLowerCase() },
    { id: 'cap', label: 'RAM cap', min: 0, max: 1024, step: 64, value: 0, unit: 'MiB', format: (v) => (v ? `${v}` : 'none') },
  ],
  simulate,
  build,
  draw,
  panel,
};
