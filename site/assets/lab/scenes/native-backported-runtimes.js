/**
 * File: site/assets/lab/scenes/native-backported-runtimes.js
 * Purpose: Structural Visual Lab scene showing foreign model files (.gguf MLA/MoE,
 *          Qwen 3.5 Gated DeltaNet, Gemma 3 Vision, SD 2.1 Diffusion) mapping directly
 *          through `nexus-detect` + `nexus-ir` into Rust `nexus-runtime` with zero
 *          file reformatting while retaining slicing, MPI, and swarm overlays.
 *
 * Security: Deterministic simulation over allow-listed tracks; text via LabPlayer APIs.
 * Dependencies: ../core.js
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const TRACKS = {
  gguf_mla: { label: 'GGUF · DeepSeek MLA / MoE', src: '.gguf v3', zeroCopyPct: 96, color: 'accent', arch: 'Absorbed MLA (576 latent KV dims) + Top-k MoE' },
  qwen35_gdn: { label: 'GGUF · Qwen 3.5 Gated DeltaNet', src: '.gguf (qwen35)', zeroCopyPct: 91, color: 'cyan', arch: '3:1 Hybrid DeltaNet O(1) recurrent state + full attn' },
  gemma3_vis: { label: 'SafeTensors · Gemma 3 Vision', src: '.safetensors', zeroCopyPct: 88, color: 'green', arch: 'SigLIP patch tower → pooled 256 multimodal tokens' },
  sd21_diff: { label: 'Diffusion · SD 2.1 Tiled VAE', src: '.safetensors', zeroCopyPct: 84, color: 'amber', arch: 'UNet continuous latent ODE + tiled VAE decoder' },
};

function simulate(p, mode) {
  const track = TRACKS[mode] || TRACKS.gguf_mla;
  const zeroCopy = Boolean(p.zeroCopy ?? 1);
  const overlays = clamp(p.overlays ?? 3, 1, 5);
  const state = {
    mode,
    track,
    zeroCopy,
    overlays,
    stage: 0,
    log: [],
  };

  const steps = [];
  const initial = snap(state);
  const push = (title, text, dur = 1.8) => steps.push({ title, text, dur, snap: snap(state) });

  state.stage = 1;
  state.log.push({ text: `nexus-detect sniffed ${track.src} safely (no pickle)`, cls: 'good' });
  push('1 · Header Sniff & TOCTOU Fence', `Read-only header validation builds nexus-ir descriptors and verifies mapped file length (${track.src}).`, 1.8);

  state.stage = 2;
  state.log.push({ text: zeroCopy ? `${track.zeroCopyPct}% zero-copy views mapped` : 'Transcoded into Q8_0 RAM slab', cls: 'hot' });
  push('2 · Zero-Copy Kernel Dispatch', `${track.arch}. Engine kernels bind tensors in place with zero weight file rewrite.`, 2.0);

  state.stage = 3;
  state.log.push({ text: `Active NEXUS overlays: ${overlays} (Slicing / MPI / Airlock / Swarm)`, cls: 'good' });
  push('3 · Transparent NEXUS Overlays', `All ${overlays} runtime capabilities run identically on top of foreign models without conversion.`, 2.0);

  return { initial, steps };
}

function build(ctx, p, mode) {
  const g = new THREE.Group();
  ctx.root.add(g);
  const blocks = [
    { x: -4.2, title: 'Foreign File', sub: TRACKS[mode].src, col: TRACKS[mode].color },
    { x: -1.4, title: 'nexus-detect + IR', sub: 'TOCTOU + bounds check', col: 'cyan' },
    { x: 1.4, title: 'Rust Engine', sub: 'Zero-copy forward', col: 'green' },
    { x: 4.2, title: 'NEXUS Overlays', sub: 'Slicing · MPI · Swarm', col: 'violet' },
  ].map((b) => {
    const m = ctx.box(2.1, 2.0, 1.3, b.col, { opacity: 0.45 });
    m.position.set(b.x, 0, 0);
    g.add(m);
    ctx.label(`nb_${b.x}`).set(b.title, b.sub, 'plain').at(b.x, 1.6, 0).show();
    return m;
  });
  const ln = ctx.line([[-3.1, 0, 0], [-2.5, 0, 0], [-0.3, 0, 0], [0.3, 0, 0], [2.5, 0, 0], [3.1, 0, 0]], 'muted', 0.8);
  g.add(ln);
  return { blocks };
}

function draw(view, from, to, k, ctx) {
  view.blocks.forEach((m, i) => {
    const active = to.stage >= i;
    ctx.paint(m, i === 0 ? to.track.color : i === 1 ? 'cyan' : i === 2 ? 'green' : 'violet', {
      opacity: active ? 0.92 : 0.28,
      emissive: to.stage === i ? 0.35 : 0,
    });
    m.scale.y = to.stage === i ? lerp(0.95, 1.1, k) : 1;
  });
}

function panel(to) {
  return [
    { kv: [['Track', to.track.label, 'hot'], ['Zero-copy share', to.zeroCopy ? `${to.track.zeroCopyPct}%` : 'transcoded RAM', 'good'], ['Active overlays', `${to.overlays}`]] },
    { title: 'Architecture', note: to.track.arch },
    { title: 'Pipeline Log', log: to.log },
  ];
}

export default {
  title: 'Backported Native Runtimes',
  camera: { pos: [0, 1.1, 12.2], target: [0, 0, 0], fov: 44 },
  legend: [['accent', 'Source model'], ['cyan', 'detect + IR'], ['green', 'Rust engine'], ['violet', 'NEXUS overlays']],
  modes: { label: 'Runtime track', value: 'gguf_mla', options: Object.entries(TRACKS).map(([id, t]) => ({ id, label: t.label })) },
  params: [
    { id: 'zeroCopy', label: 'Zero-copy mmap', min: 0, max: 1, step: 1, value: 1, format: (v) => (v ? 'on' : 'transcode') },
    { id: 'overlays', label: 'Active overlays', min: 1, max: 5, step: 1, value: 3 },
  ],
  simulate,
  build,
  draw,
  panel,
};
