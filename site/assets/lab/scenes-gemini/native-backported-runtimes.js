/**
 * File: site/assets/lab/scenes-gemini/native-backported-runtimes.js
 * Purpose: Interactive 3D Visual Lab scene for "Backported Native Runtimes &
 *          Zero-Reformat Execution". Shows native `.gguf`, `.safetensors`,
 *          `.onnx`, `.mlx`, DeepSeek MLA/MoE, Qwen 3.5 Gated DeltaNet,
 *          Gemma 3 Vision (SigLIP), and SD 2.1 Multi-Step Diffusion entering
 *          `nexus-detect` + `nexus-ir` zero-copy adapters and executing inside
 *          Rust `nexus-runtime` while transparently gaining NEXUS overlays
 *          (Dynamic Slicing, Mid-Prompt Injection, Airlock, Safeguards, Peer
 *          Swarm) WITHOUT rewriting the original model file.
 *
 * Inputs:  User-selected `mode` (one of 5 backported/adapter tracks) and
 *          parameters (`overlays`, `zeroCopy`) clamped by LabPlayer.
 * Outputs: Pure deterministic snapshots, Three.js geometry in `ctx.root`,
 *          projected labels, and telemetry panel data.
 *
 * Trust boundaries: Local client-side visualization only. Documents real
 *          `UNX-SEC` boundaries: bounds-checked header parsers, pickle refusal
 *          (CWE-502), TOCTOU file-length verification (CWE-367), and isolated
 *          helper processes for foreign runtimes (`UNX-RUN-01`).
 *
 * Security controls:
 *   - CSP `script-src 'self'; style-src 'self'` & CWE-79: `textContent` only.
 *   - CWE-20 & CWE-400: strict mode allow-list and bounded simulation steps.
 *
 * Dependencies: ../core.js (LabPlayer helpers and vendored Three.js r187).
 */

import { THREE, lerp, clamp, snap } from '../core.js';

const TRACKS = {
  gguf_mla: {
    label: 'GGUF · DeepSeek MLA / MoE',
    format: '.gguf (v3)',
    laneIndex: 0,
    color: 'accent',
    execution: 'In-process Rust (nexus-runtime)',
    zeroCopySupport: true,
    zeroCopyPct: 96,
    archDetail: 'Absorbed MLA (576 latent KV dims vs 5120+) + Top-k Group MoE',
    rustFiles: 'engine.rs (run_mla_attention_block) · arch.rs',
    mappings: [
      ['blk.N.attn_kv_a_mqa', 'attn.kv_a_proj_with_mqa', 'mmap Q4_0 / Q8_0'],
      ['blk.N.attn_kv_b', 'attn.kv_b_proj (1 GiB cache)', 'absorbed W_UK / W_UV'],
      ['blk.N.ffn_gate_exps', 'moe.experts[e].gate', 'zero-copy expert slice'],
    ],
    formula: 'c_kv(512) + k_pe(64) = 576 vals/tok\nq_abs = W_UK^T · q_nope  (absorbed MLA)',
    honestStatus: 'Built & tested natively in Rust (NRT-3; DeepSeek-V2-Lite 16B & V3/R1 671B layout).',
  },
  qwen35_gdn: {
    label: 'GGUF · Qwen 3.5 Gated DeltaNet',
    format: '.gguf (qwen35)',
    laneIndex: 1,
    color: 'cyan',
    execution: 'In-process Rust (gated_delta.rs)',
    zeroCopySupport: true,
    zeroCopyPct: 91,
    archDetail: '3:1 Hybrid (3 Gated DeltaNet linear layers + 1 gated full-attention)',
    rustFiles: 'gated_delta.rs (gdn_step) · engine.rs',
    mappings: [
      ['blk.N.attn_qkv_gate', 'split [qkv | z] along rows', 'checked row-stride split'],
      ['blk.N.ssm_beta_alpha', 'split [beta | alpha]', 'finite A <= 0 decay guard'],
      ['blk.N.ffn_gate_shexp', 'moe.shared_expert_gate', 'sigmoid(w·x) gate'],
    ],
    formula: 'S_t = exp(g_t)·S_{t-1} + k_t·(β_t·(v_t − S^T k_t))^T\nO(1) recurrent state (~20 MB/seq on 0.8B)',
    honestStatus: 'Built & tested natively in Rust (NRT-3; 3:1 DeltaNet + Gated Attention, Qwen3.5 0.8B verified).',
  },
  safetensors_vis: {
    label: 'Safetensors / mmproj · Gemma 3 Vision',
    format: '.safetensors + mmproj',
    laneIndex: 2,
    color: 'green',
    execution: 'In-process Rust (vision_gemma3.rs)',
    zeroCopySupport: true,
    zeroCopyPct: 88,
    archDetail: 'SigLIP ViT (27 blocks, 4096 patches -> 4×4 pool -> 256 bidirectional soft tokens)',
    rustFiles: 'vision_gemma3.rs · vision_qwen2vl.rs',
    mappings: [
      ['v.patch_embd.weight', '14×14 patch projection', 'F16 read-only view'],
      ['mm.input_projection', '4×4 avg-pool + RMSNorm(1+w)', '256 image soft tokens'],
      ['text.embed_tokens', 'bidirectional image span', 'forward_embeddings_block'],
    ],
    formula: '896×896 -> 64×64 patches -> 4×4 pool = 256 tokens\nM-RoPE (Qwen2-VL): [t, t+row, t+col]',
    honestStatus: 'Built & tested natively in Rust (NRT-1 Gemma 3 + NRT-5 SmolVLM & Qwen2-VL).',
  },
  diffusion_sd: {
    label: 'Safetensors · SD 2.1 Multi-Step Diffusion',
    format: '.safetensors (SD 2.1)',
    laneIndex: 3,
    color: 'violet',
    execution: 'In-process Rust (image_diffusion_sd.rs)',
    zeroCopySupport: false,
    zeroCopyPct: 0,
    archDetail: 'CLIP text encoder + 1024-wide U-Net + DDIM/UniPC + StepHook/SkipHook + VAE',
    rustFiles: 'image_diffusion_sd.rs · image_produce.rs',
    mappings: [
      ['text_encoder/*.safetensors', 'CLIP 77-tok cond/uncond', 'bounded VarBuilder buffer'],
      ['unet/diffusion_pytorch_model', 'CFG doubled batch (2×)', 'StepHook + SkipHook'],
      ['vae/diffusion_pytorch_model', 'Latent -> RGB8 decode', 'output safety gate'],
    ],
    formula: 'ε_cfg = ε_uncond + s · (ε_cond − ε_uncond)\ns ∈ [1.0, 20.0], steps ∈ [1, 100]',
    honestStatus: 'Built & tested natively in Rust (NRT-7; safetensors buffered with size caps, zero unsafe mmap).',
  },
  onnx_mlx: {
    label: 'ONNX / MLX · Isolated UNX & Phased Adapter',
    format: '.onnx / .mlx',
    laneIndex: 4,
    color: 'amber',
    execution: 'UNX-RUN-01 Isolated Helper (O_RDONLY FD)',
    zeroCopySupport: false,
    zeroCopyPct: 0,
    archDetail: 'Header detection + isolated child process (length-prefixed JSON-RPC, zero network)',
    rustFiles: 'backend_protocol.rs · supervisor.rs (NFL-4 planned)',
    mappings: [
      ['model.onnx / weights.mlx', 'nexus-detect magic + schema', 'bounds-checked header'],
      ['fd_table[0] (O_RDONLY)', 'inherited read-only FD', 'no path reopen (CWE-367)'],
      ['unx.invoke stream', 'JSON-RPC over anon pipe', 'seccomp / AppContainer'],
    ],
    formula: 'offset(i,j) = base + (i·s_0 + j·s_1)·b_elem\nFD handoff: (slot, offset, len, sha256)',
    honestStatus: 'ONNX helpers use UNX-RUN-01 isolated child pipes; native MLX/FP8/AWQ in-process loaders are planned (NFL-4).',
  },
};

const OVERLAY_NAMES = [
  { id: 'slicing', label: 'Dynamic Slicing', color: 'accent' },
  { id: 'mpx', label: 'Mid-Prompt Inject', color: 'cyan' },
  { id: 'airlock', label: 'Data Airlock', color: 'green' },
  { id: 'safeguards', label: 'Safeguards Gate', color: 'red' },
  { id: 'swarm', label: 'Peer Swarm', color: 'violet' },
];

/**
 * Simulate the 5-step zero-reformat backported execution pipeline.
 *
 * @param {{ overlays: number, zeroCopy: number }} rawParams
 * @param {string} rawMode
 * @returns {{ initial: object, steps: Array<object> }}
 */
function simulate(rawParams, rawMode) {
  // SECURITY: allow-list mode and clamp slider parameters (CWE-20, CWE-400).
  const mode = Object.prototype.hasOwnProperty.call(TRACKS, rawMode) ? rawMode : 'gguf_mla';
  const overlays = clamp(Math.round(rawParams.overlays ?? 5), 1, 5);
  const zeroCopy = clamp(Math.round(rawParams.zeroCopy ?? 1), 0, 1) === 1;
  const tr = TRACKS[mode];

  const effectiveZeroCopyPct = zeroCopy && tr.zeroCopySupport ? tr.zeroCopyPct : 0;
  const transcodedPct = 100 - effectiveZeroCopyPct;

  const makeSnap = (stage, packetX, overlaysActive, log) => snap({
    mode,
    tr,
    overlays,
    zeroCopy,
    effectiveZeroCopyPct,
    transcodedPct,
    stage,
    packetX,
    overlaysActive,
    sourceBytesMutated: 0,
    log,
  });

  const logs = [];
  const initial = makeSnap('idle', -6.8, 0, []);
  const steps = [];

  logs.push({ text: `Open read-only handle on ${tr.format} (TOCTOU length check passed, 0 bytes mutated)`, cls: 'hot' });
  steps.push({
    title: `1 · Read-Only Format Intake (${tr.format})`,
    text: `Original ${tr.format} artifact stays untouched on disk (0 bytes rewritten, no duplicate .nxm conversion copy). Symlinks escaping the models directory and pickle checkpoints (.pt/.bin) are refused immediately.`,
    dur: 1.9,
    snap: makeSnap('intake', -6.2, 0, [...logs]),
  });

  logs.push({ text: `nexus-detect classifies ${tr.label}; bounds-checked header verified`, cls: 'hot' });
  steps.push({
    title: '2 · nexus-detect & Bounds-Checked Header Inspection',
    text: `Header metadata, tensor shapes, and dtype tables are validated with checked arithmetic (CWE-125, CWE-190). Unknown architectures or malformed shapes fail closed before any allocation.`,
    dur: 1.9,
    snap: makeSnap('detect', -3.0, 0, [...logs]),
  });

  logs.push({
    text: effectiveZeroCopyPct > 0
      ? `nexus-ir binds ${effectiveZeroCopyPct}% tensors via zero-copy mmap region views (${transcodedPct}% transcoded)`
      : `nexus-ir binds bounded RAM buffers / O_RDONLY FD handoff (${tr.execution})`,
    cls: effectiveZeroCopyPct > 0 ? 'good' : 'warn',
  });
  steps.push({
    title: '3 · nexus-ir Zero-Copy Stride & Layout Adapter',
    text: effectiveZeroCopyPct > 0
      ? `Region-backed NexusFile maps native F32/F16/Q8_0/Q4_0 slices directly at source offsets with zero copy (${effectiveZeroCopyPct}%). Remaining K-quant/split tensors transcode once into bounded RAM.`
      : `Weights cross into ${tr.execution} via bounded verified buffers or inherited read-only FDs without modifying the source file on disk.`,
    dur: 2.0,
    snap: makeSnap('ir', 0.2, 0, [...logs]),
  });

  logs.push({ text: `Executing natively inside ${tr.execution}: ${tr.archDetail}`, cls: 'hot' });
  steps.push({
    title: `4 · Native Backported Core (${tr.label})`,
    text: `${tr.archDetail}. Upstream architecture semantics are compiled directly into Rust (${tr.rustFiles}) rather than shelling out to an uncontrolled external server.`,
    dur: 2.1,
    snap: makeSnap('core', 3.4, 0, [...logs]),
  });

  const activeNames = OVERLAY_NAMES.slice(0, overlays).map((o) => o.label).join(', ');
  logs.push({ text: `${overlays} NEXUS overlays attached cleanly: ${activeNames}`, cls: 'good' });
  steps.push({
    title: `5 · Transparent NEXUS Overlays (${overlays}/5 Active)`,
    text: `Because execution flows through NexusFile + GenSession, the unmodified model automatically gains ${activeNames} while the original ${tr.format} stays 100% byte-identical.`,
    dur: 2.4,
    snap: makeSnap('overlays', 5.2, overlays, [...logs]),
  });

  return { initial, steps };
}

/* ---------------------------------------------------------------- 3D Scene */

/**
 * Build the 3D multi-track runtime bridge: 5 format intake lanes on the left,
 * nexus-detect + nexus-ir prism bridge in the center, Rust nexus-runtime core
 * on the right, and 5 overhead NEXUS overlay halo nodes with vertical beams.
 */
function build(ctx) {
  const root = new THREE.Group();
  ctx.root.add(root);

  // Left: 5 incoming native format tracks.
  const trackKeys = Object.keys(TRACKS);
  const trackMeshes = [];
  for (let i = 0; i < trackKeys.length; i++) {
    const tr = TRACKS[trackKeys[i]];
    const z = (i - 2) * 1.45;
    const block = ctx.box(2.1, 0.72, 0.95, tr.color, { opacity: 0.4, edgeColor: tr.color, edgeOpacity: 0.8 });
    block.position.set(-6.4, 0, z);
    root.add(block);
    const rail = ctx.line([[-5.35, 0, z], [-3.2, 0, 0]], tr.color, 0.55);
    root.add(rail);
    trackMeshes.push({ key: trackKeys[i], block, rail, z, color: tr.color });
    ctx.label(`trk-${i}`).set(tr.format, '', 'plain').at(-6.4, 0.72, z).show();
  }

  // Center-Left: nexus-detect + nexus-ir Zero-Copy Bridge Arch.
  const detectGate = ctx.box(1.5, 2.8, 3.6, 'cyan', { opacity: 0.16, edgeColor: 'cyan', edgeOpacity: 0.85 });
  detectGate.position.set(-2.6, 0.4, 0);
  root.add(detectGate);
  ctx.label('det-lbl').set('nexus-detect', 'bounds & dtype check', 'hot').at(-2.6, 2.25, 0).show();

  const irPrism = new THREE.Mesh(
    new THREE.OctahedronGeometry(1.15, 0),
    ctx.mat('accent', { opacity: 0.55, emissive: 0.28 }),
  );
  irPrism.position.set(0.2, 0.4, 0);
  root.add(irPrism);
  ctx.label('ir-lbl').set('nexus-ir Adapter', 'zero-copy stride view', 'hot').at(0.2, 2.05, 0).show();

  // Center-Right: Rust nexus-runtime Engine Core.
  const coreBox = ctx.box(2.8, 2.4, 2.8, 'surface-2', { opacity: 0.35, edgeColor: 'green', edgeOpacity: 0.9 });
  coreBox.position.set(4.1, 0.4, 0);
  root.add(coreBox);
  const coreRotor = new THREE.Mesh(
    new THREE.TorusGeometry(1.05, 0.16, 12, 32),
    ctx.mat('green', { emissive: 0.35 }),
  );
  coreRotor.position.set(4.1, 0.4, 0);
  root.add(coreRotor);
  ctx.label('core-lbl').set('Rust nexus-runtime', 'native backported core', 'good').at(4.1, -1.35, 0).show();

  // Overhead Halo: 5 NEXUS Overlay Nodes dropping beams into the runtime core.
  const overlayNodes = [];
  for (let i = 0; i < OVERLAY_NAMES.length; i++) {
    const ov = OVERLAY_NAMES[i];
    const ang = ((i - 2) / 5) * Math.PI * 1.15;
    const ox = 4.1 + Math.sin(ang) * 2.55;
    const oz = Math.cos(ang) * 2.35 - 1.2;
    const oy = 3.55;
    const orb = ctx.box(0.85, 0.52, 0.85, ov.color, { opacity: 0.4, edgeColor: ov.color, edgeOpacity: 0.9 });
    orb.position.set(ox, oy, oz);
    root.add(orb);
    const beam = ctx.line([[ox, oy - 0.3, oz], [4.1, 1.4, 0]], ov.color, 0.85);
    root.add(beam);
    overlayNodes.push({ ov, orb, beam, ox, oy, oz });
  }

  // Flowing tensor packet traversing the bridge.
  const packet = ctx.box(0.75, 0.75, 0.75, 'accent', { emissive: 0.5 });
  root.add(packet);

  return { root, trackMeshes, detectGate, irPrism, coreBox, coreRotor, overlayNodes, packet };
}

/**
 * Draw interpolated runtime bridge frame: highlights active format track,
 * animates tensor view packet through detect -> IR -> Rust core, and activates
 * the transparent NEXUS overlay beams.
 */
function draw(view, from, to, k, ctx) {
  const tr = to.tr;
  let startZ = 0;

  for (const tm of view.trackMeshes) {
    const selected = tm.key === to.mode;
    if (selected) startZ = tm.z;
    ctx.paint(tm.block, tm.color, { opacity: selected ? 0.9 : 0.2, emissive: selected ? 0.35 : 0 });
  }

  const px = lerp(from.packetX ?? -6.4, to.packetX ?? -6.4, k);
  const pz = px < -3.0 ? lerp(startZ, 0, clamp((px + 6.4) / 3.4, 0, 1)) : 0;
  view.packet.position.set(px, 0.4 + Math.sin(k * Math.PI) * 0.35, pz);
  ctx.paint(view.packet, tr.color, { emissive: 0.5 });

  view.irPrism.rotation.y = k * Math.PI + (to.stage === 'ir' ? 0.8 : 0.2);
  view.coreRotor.rotation.x = k * Math.PI * 1.4;
  view.coreRotor.rotation.y = k * Math.PI * 0.8;
  ctx.paint(view.coreRotor, tr.color, { emissive: to.stage === 'core' || to.stage === 'overlays' ? 0.5 : 0.2 });

  const activeOv = to.overlaysActive ?? 0;
  for (let i = 0; i < view.overlayNodes.length; i++) {
    const n = view.overlayNodes[i];
    const on = i < activeOv;
    const enabled = i < to.overlays;
    ctx.paint(n.orb, n.ov.color, { opacity: on ? 0.92 : enabled ? 0.35 : 0.1, emissive: on ? 0.45 : 0 });
    n.beam.visible = on;
    ctx.label(`ov-${i}`).set(n.ov.label, on ? 'ACTIVE' : enabled ? 'ready' : 'off', on ? 'good' : 'plain').at(n.ox, n.oy + 0.58, n.oz).show(enabled);
  }

  ctx.label('src-badge').set('Original File: 0 Bytes Rewritten', tr.format, 'good').at(-6.4, 1.85, startZ).show();
  ctx.label('pkt-lbl').set(to.stage.toUpperCase(), to.effectiveZeroCopyPct > 0 ? 'zero-copy view' : 'bounded buffer', 'packet').at(px, 1.35, pz).show(to.stage !== 'idle');
}

/**
 * Render structured telemetry panel for native backported runtime execution.
 */
function panel(to) {
  const tr = to.tr;
  return [
    {
      title: 'Zero-Reformat Runtime Bridge',
      kv: [
        ['selected track', tr.label, 'hot'],
        ['source format', tr.format],
        ['source bytes rewritten', '0 B (immutable read-only)', 'good'],
        ['execution path', tr.execution],
        ['zero-copy mmap share', `${to.effectiveZeroCopyPct}%`, to.effectiveZeroCopyPct > 0 ? 'good' : 'warn'],
        ['active NEXUS overlays', `${to.overlaysActive} / ${to.overlays}`, to.overlaysActive > 0 ? 'good' : 'hot'],
      ],
    },
    {
      title: 'Memory Footprint Split',
      meter: {
        label: 'Zero-copy vs Transcode',
        total: 100,
        parts: [
          { value: to.effectiveZeroCopyPct, cls: 'ok' },
          { value: to.transcodedPct, cls: 'warn' },
        ],
        left: `Zero-copy ${to.effectiveZeroCopyPct}%`,
        right: `RAM buffer ${to.transcodedPct}%`,
      },
    },
    {
      title: 'Tensor Layout & Stride Translation',
      table: {
        head: ['source tensor', 'NEXUS IR role', 'mode'],
        rows: tr.mappings.map((m) => ({ cells: m, cls: to.stage === 'ir' || to.stage === 'core' ? 'hot' : '' })),
      },
    },
    {
      title: 'Bridge Event Log',
      log: to.log || [],
    },
    {
      title: 'Architecture & Stride Math',
      formula: tr.formula,
    },
    {
      note: tr.honestStatus,
    },
  ];
}

export default {
  title: 'Backported Native Runtimes & Zero-Reformat Execution',
  camera: { pos: [0.5, 7.2, 16.2], target: [-0.4, 0.8, 0], fov: 39 },
  legend: [
    ['accent', 'GGUF / MLA / IR prism'],
    ['cyan', 'Qwen 3.5 GDN / nexus-detect'],
    ['green', 'Gemma 3 Vision / zero-copy'],
    ['violet', 'SD 2.1 Diffusion / Swarm'],
    ['amber', 'ONNX / MLX isolated helper'],
  ],
  modes: {
    label: 'Runtime Track',
    value: 'gguf_mla',
    options: [
      { id: 'gguf_mla', label: 'GGUF · DeepSeek MLA / MoE (Rust)' },
      { id: 'qwen35_gdn', label: 'GGUF · Qwen 3.5 Gated DeltaNet (Rust)' },
      { id: 'safetensors_vis', label: 'Safetensors · Gemma 3 Vision SigLIP (Rust)' },
      { id: 'diffusion_sd', label: 'Safetensors · SD 2.1 Multi-Step Diffusion (Rust)' },
      { id: 'onnx_mlx', label: 'ONNX / MLX · Isolated UNX Helper Track' },
    ],
  },
  params: [
    { id: 'overlays', label: 'NEXUS Overlays', min: 1, max: 5, step: 1, value: 5, format: (v) => `${v} / 5` },
    { id: 'zeroCopy', label: 'Mapping Mode', min: 0, max: 1, step: 1, value: 1, format: (v) => (v ? 'Zero-Copy mmap' : 'RAM Transcode') },
  ],
  simulate,
  build,
  draw,
  panel,
};
