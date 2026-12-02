/**
 * File: site/assets/lab/scenes-gemini/direct-loading.js
 * Purpose: Gemini 3D Visual Lab scene — Zero-Copy `memmap2` Virtual-Address Projection.
 *          Visualizes how NEXUS Engine maps on-disk `.gguf` (v2/v3 quantized blocks),
 *          `.safetensors` (8-byte LE header length + JSON tensor table), Ollama blob
 *          manifests, and LM Studio split directories directly into OS virtual memory
 *          page tables and `nexus-runtime` region-backed `NexusFile` tensor views with
 *          zero disk duplication, showing `nexus-detect` magic-byte sniffing, alignment
 *          offsets, demand-paged mmap residency (minor page faults), and bounded
 *          one-time transcoding of non-native dtypes.
 *
 * Inputs:  User-selected container mode (`gguf` | `safetensors` | `ollama` | `lmstudio`)
 *          and clamped numeric parameters (`target`, `cap`, `faultRate`) supplied by
 *          `LabPlayer` (`../core.js`).
 * Outputs: Pure simulation snapshots, Three.js scene graph added to `ctx.root`, and
 *          structured telemetry panel data rendered via `textContent` / CSSOM.
 *
 * Trust Boundaries:
 *   - All UI parameter inputs cross from DOM sliders into `simulate()` and are strictly
 *     clamped/allow-listed before use (CWE-20).
 *   - Modeled file headers represent untrusted external model weights (`UNX-SR-02`).
 *
 * Security Controls:
 *   - CSP (`script-src 'self'`, `style-src 'self'`) & CWE-79: zero `innerHTML`, zero
 *     inline styles, zero network calls; every label/panel string uses `LabPlayer` APIs.
 *   - CWE-400 (Uncontrolled Resource Consumption): fixed geometry counts, rounded
 *     material cache keys, and simulated `max_transcoded_mb` pre-allocation cap checks.
 *   - CWE-190 / CWE-125 (modeled runtime invariants): checked offset arithmetic
 *     `off + len <= file_len`, alignment checks (`32 B` / `64 B` / `8 B`), and
 *     fail-closed refusal of unsupported quantization codebooks or over-cap loads.
 *
 * Dependencies: ../core.js (Three.js r187 via vendored ES module and `LabPlayer` helpers).
 */

import { THREE, lerp, clamp, bytes, snap } from '../core.js';

/** Bytes per weight for GGUF / safetensors quantization & floating-point block layouts. */
const BPW = Object.freeze({
  F32: 4.0,
  F16: 2.0,
  BF16: 2.0,
  Q8_0: 34 / 32,
  Q4_0: 18 / 32,
  Q4_K: 144 / 256,
  Q6_K: 210 / 256,
});

/** Native dtypes executed directly from read-only mmap slices with zero copying. */
const NATIVE_DTYPES = new Set(['F32', 'F16', 'Q8_0', 'Q4_0']);

/** Transcode destination dtypes for non-native tensors (`crates/nexus-ollama/src/direct.rs`). */
const TARGETS = Object.freeze(['Q8_0', 'Q4_0', 'F16']);

/** Theme color token assigned to each tensor dtype (synchronized via `ctx.mat`). */
const DTYPE_COLOR = Object.freeze({
  F32: 'muted',
  F16: 'cyan',
  BF16: 'orange',
  Q8_0: 'accent',
  Q4_0: 'green',
  Q4_K: 'violet',
  Q6_K: 'amber',
});

/** Allow-listed model container profiles modeled after real NEXUS direct-load paths. */
const CONTAINERS = Object.freeze({
  gguf: {
    id: 'gguf',
    name: 'qwen2.5-1.5b-q8_0.gguf',
    formatTag: 'gguf-direct (v3)',
    magicHex: '47 47 55 46 03 00 00 00',
    magicLabel: '"GGUF" v3 LE',
    headerDesc: 'KV metadata + tensor info table',
    headerBytes: 1_835_008,
    align: 32,
    shards: 1,
    sourceNote: 'Single GGUF v3 file on NVMe; all blocks Q8_0 / Q4_0 / F32.',
    tensors: [
      { name: 'token_embd.weight', params: 233e6, dtype: 'Q8_0', shard: 0 },
      { name: 'blk.0-5.attn+ffn', params: 265e6, dtype: 'Q8_0', shard: 0 },
      { name: 'blk.6-11.attn+ffn', params: 265e6, dtype: 'Q8_0', shard: 0 },
      { name: 'blk.12-17.attn+ffn', params: 265e6, dtype: 'Q4_0', shard: 0 },
      { name: 'blk.18-23.attn+ffn', params: 265e6, dtype: 'Q4_0', shard: 0 },
      { name: 'blk.24-27.attn+ffn', params: 180e6, dtype: 'Q8_0', shard: 0 },
      { name: 'output_norm.weight', params: 1.5e6, dtype: 'F32', shard: 0 },
    ],
  },
  safetensors: {
    id: 'safetensors',
    name: 'model.safetensors (HF folder)',
    formatTag: 'safetensors-direct',
    magicHex: 'B8 4C 00 00 00 00 00 00 7B 22',
    magicLabel: 'u64 LE hdr_len + JSON "{"',
    headerDesc: '8-byte LE length (<= 100 MiB) + JSON offsets',
    headerBytes: 19_640,
    align: 8,
    shards: 1,
    sourceNote: 'Hugging Face folder: config.json + tokenizer.json + model.safetensors.',
    tensors: [
      { name: 'model.embed_tokens', params: 136e6, dtype: 'F16', shard: 0 },
      { name: 'layers.0-5.proj', params: 120e6, dtype: 'BF16', shard: 0 },
      { name: 'layers.6-11.proj', params: 120e6, dtype: 'BF16', shard: 0 },
      { name: 'layers.12-17.proj', params: 120e6, dtype: 'F16', shard: 0 },
      { name: 'layers.18-23.proj', params: 120e6, dtype: 'BF16', shard: 0 },
      { name: 'lm_head.weight', params: 136e6, dtype: 'F16', shard: 0 },
      { name: 'model.norm.weight', params: 0.8e6, dtype: 'F32', shard: 0 },
    ],
  },
  ollama: {
    id: 'ollama',
    name: 'ollama:qwen2.5:1.5b (sha256 blob)',
    formatTag: 'ollama-direct',
    magicHex: '47 47 55 46 03 00 00 00',
    magicLabel: 'manifest -> blobs/sha256-* (GGUF)',
    headerDesc: 'OCI manifest JSON + GGUF blob + chat template',
    headerBytes: 2_097_152,
    align: 32,
    shards: 1,
    sourceNote: 'Resolved directly from Ollama blob store without running ollama serve.',
    tensors: [
      { name: 'token_embd.weight', params: 233e6, dtype: 'Q8_0', shard: 0 },
      { name: 'blk.0-5.q4_k', params: 265e6, dtype: 'Q4_K', shard: 0 },
      { name: 'blk.6-11.q6_k', params: 265e6, dtype: 'Q6_K', shard: 0 },
      { name: 'blk.12-17.q4_k', params: 265e6, dtype: 'Q4_K', shard: 0 },
      { name: 'blk.18-23.q6_k', params: 265e6, dtype: 'Q6_K', shard: 0 },
      { name: 'blk.24-27.q4_k', params: 180e6, dtype: 'Q4_K', shard: 0 },
      { name: 'output_norm.weight', params: 1.5e6, dtype: 'F32', shard: 0 },
    ],
  },
  lmstudio: {
    id: 'lmstudio',
    name: 'lmstudio/model-0000{1..3}-of-00003.gguf',
    formatTag: 'lmstudio-split-direct',
    magicHex: '47 47 55 46 03 00 00 00',
    magicLabel: '"GGUF" v3 + split.count=3',
    headerDesc: '3 shard mappings (split.no = 0, 1, 2)',
    headerBytes: 1_572_864,
    align: 32,
    shards: 3,
    sourceNote: 'LM Studio multi-shard GGUF directory mapped as 3 read-only mmap regions.',
    tensors: [
      { name: 'shard0: token_embd', params: 233e6, dtype: 'Q4_0', shard: 0 },
      { name: 'shard0: blk.0-7', params: 310e6, dtype: 'Q4_0', shard: 0 },
      { name: 'shard1: blk.8-15', params: 310e6, dtype: 'Q4_0', shard: 1 },
      { name: 'shard1: blk.16-19', params: 180e6, dtype: 'Q8_0', shard: 1 },
      { name: 'shard2: blk.20-27', params: 310e6, dtype: 'Q4_0', shard: 2 },
      { name: 'shard2: lm_head', params: 233e6, dtype: 'Q8_0', shard: 2 },
      { name: 'shard2: norms', params: 1.5e6, dtype: 'F32', shard: 2 },
    ],
  },
});

/** Align an integer byte offset upward to a power-of-two boundary. */
function alignUp(val, align) {
  return Math.ceil(val / align) * align;
}

/** Format a hex virtual or file offset cleanly. */
function hexAddr(n) {
  return `0x${Math.max(0, Math.floor(n)).toString(16).padStart(8, '0')}`;
}

/**
 * Run the deterministic zero-copy `memmap2` loading simulation once.
 *
 * @param {object} p    Clamped slider parameters `{ target, cap, faultRate }`.
 * @param {string} mode Allow-listed container mode key.
 * @returns {{ initial: object, steps: Array<object> }} Timeline snapshots.
 *
 * Security: Allow-lists `mode` and clamps all numeric parameters (CWE-20) to guarantee
 *           finite, bounded iteration and prevent uncontrolled memory modeling (CWE-400).
 */
function simulate(p, mode) {
  // SECURITY: strict allow-list lookup for container mode (CWE-20).
  const cfg = CONTAINERS[mode] || CONTAINERS.gguf;
  const targetIdx = clamp(Math.round(Number(p.target) || 0), 0, TARGETS.length - 1);
  const target = TARGETS[targetIdx];
  const capMiB = clamp(Number(p.cap) || 0, 0, 2048);
  const capBytes = capMiB > 0 ? capMiB * 1024 * 1024 : Infinity;
  const faultFrac = clamp(Number(p.faultRate) || 60, 20, 100) / 100;

  const baseVA = 0x7f100000;
  let cursor = alignUp(cfg.headerBytes, cfg.align);
  const tensors = cfg.tensors.map((t, idx) => {
    const srcBytes = Math.round(t.params * BPW[t.dtype]);
    const alignedLen = alignUp(srcBytes, cfg.align);
    const offset = cursor;
    const vaStart = baseVA + t.shard * 0x40000000 + offset;
    cursor += alignedLen;
    return {
      idx,
      name: t.name,
      params: t.params,
      dtype: t.dtype,
      shard: t.shard,
      srcBytes,
      offset,
      vaStart,
      native: NATIVE_DTYPES.has(t.dtype),
      state: 'pending', // 'pending' | 'zero-copy' | 'transcoded' | 'over-cap'
      ramBytes: 0,
      faultedPages: 0,
      totalPages: Math.max(1, Math.ceil(srcBytes / 4096)),
    };
  });

  const diskTotal = cursor;
  const pteTotal = 28; // 7 tensor columns x 4 page rows in 3D PTE matrix
  const state = {
    mode: cfg.id,
    name: cfg.name,
    formatTag: cfg.formatTag,
    magicHex: cfg.magicHex,
    magicLabel: cfg.magicLabel,
    headerDesc: cfg.headerDesc,
    align: cfg.align,
    shards: cfg.shards,
    target,
    capBytes: capMiB > 0 ? capBytes : 0,
    faultFrac,
    diskTotal,
    phase: 'idle', // 'sniff' | 'mmap' | 'bind' | 'fault' | 'ready' | 'refused'
    curTensor: -1,
    sniffProgress: 0,
    vszBytes: 0,
    mappedNativeBytes: 0,
    rssMmapBytes: 0,
    transcodedRamBytes: 0,
    diskDupBytes: 0,
    pageFaults: 0,
    activePtes: new Array(pteTotal).fill(0), // 0=unmapped, 1=mapped-cold, 2=resident-hot, 3=ram-transcoded, 4=refused
    refusedMsg: '',
    tensors: [],
    log: [],
  };

  const sync = () => {
    state.tensors = tensors.map((t) => ({
      name: t.name,
      dtype: t.dtype,
      shard: t.shard,
      srcBytes: t.srcBytes,
      offset: t.offset,
      vaStart: t.vaStart,
      native: t.native,
      state: t.state,
      ramBytes: t.ramBytes,
      faultedPages: t.faultedPages,
      totalPages: t.totalPages,
    }));
  };

  sync();
  const initial = snap(state);
  const steps = [];
  const push = (title, text, dur = 2.0) => {
    sync();
    steps.push({ title, text, dur, snap: snap(state) });
  };

  // Step 1: nexus-detect magic-byte sniffing & bounds verification
  state.phase = 'sniff';
  state.sniffProgress = 1;
  state.log.push({ text: `sniff: ${cfg.magicLabel} · align=${cfg.align}B`, cls: 'hot' });
  push(
    '1. nexus-detect magic-byte sniffing',
    `${cfg.name}: nexus-detect reads offset 0x00..0x40 (${cfg.magicHex}) directly from the confined file handle—never trusting the filename extension (UNX-SR-02). Header metadata (${bytes(cfg.headerBytes)}) is parsed with checked_add bounds checks and anti-polyglot verification.`,
    2.4,
  );

  // Step 2: memmap2 read-only virtual address projection (zero disk copy)
  state.phase = 'mmap';
  state.vszBytes = diskTotal;
  for (let i = 0; i < pteTotal; i++) state.activePtes[i] = 1;
  state.log.push({ text: `mmap(PROT_READ, MAP_PRIVATE): VSZ ${bytes(diskTotal)} · 0 B copied`, cls: 'good' });
  push(
    '2. memmap2 virtual-address projection (VSZ)',
    `memmap2::MmapOptions::map() projects ${cfg.shards > 1 ? `${cfg.shards} shard files` : 'the on-disk container'} into process virtual address space starting at ${hexAddr(baseVA)}. Zero bytes are duplicated on disk and physical RSS starts near 0 B because the OS creates cold page-table entries (PTEs).`,
    2.4,
  );

  // Step 3..N: Per-tensor TensorSink binding (zero-copy view vs bounded RAM transcode)
  state.phase = 'bind';
  for (let i = 0; i < tensors.length; i++) {
    const t = tensors[i];
    state.curTensor = i;
    const colBase = i * 4;

    if (t.native) {
      t.state = 'zero-copy';
      state.mappedNativeBytes += t.srcBytes;
      state.activePtes[colBase] = 1;
      state.activePtes[colBase + 1] = 1;
      state.log.push({ text: `${t.name} [${t.dtype}] → zero-copy VA ${hexAddr(t.vaStart)}`, cls: 'good' });
      push(
        `Zero-copy view: ${t.name}`,
        `${t.dtype} matches a native NEXUS kernel. TensorSink records an immutable slice view (region=${t.shard}, off=${hexAddr(t.offset)}, len=${bytes(t.srcBytes)}, align=${cfg.align}B) straight into the mmap window—zero RAM allocation and zero disk copy.`,
        1.7,
      );
    } else {
      const needRam = Math.round(t.params * BPW[target]);
      // SECURITY: enforce operator RAM cap prior to allocating transcoded tensor buffer (CWE-400).
      if (state.transcodedRamBytes + needRam > capBytes) {
        t.state = 'over-cap';
        state.phase = 'refused';
        state.refusedMsg = `${t.name} (${t.dtype}→${target}) needs ${bytes(needRam)}, exceeding cap ${bytes(capBytes)}`;
        for (let r = 0; r < 4; r++) state.activePtes[colBase + r] = 4;
        state.log.push({ text: `REFUSED: ${t.name} exceeds RAM cap ${bytes(capBytes)}`, cls: 'bad' });
        push(
          `Fail-closed cap refusal: ${t.name}`,
          `Transcoding ${t.name} (${t.dtype} → ${target}) requires ${bytes(needRam)}, which would exceed max_transcoded_mb (${bytes(capBytes)}). Checked before allocation (CWE-400), NEXUS aborts cleanly without half-loaded weights. Raise the RAM cap or target Q4_0.`,
          2.6,
        );
        return { initial, steps };
      }
      t.state = 'transcoded';
      t.ramBytes = needRam;
      state.transcodedRamBytes += needRam;
      for (let r = 0; r < 4; r++) state.activePtes[colBase + r] = 3;
      state.log.push({ text: `${t.name} [${t.dtype}→${target}] transcoded ${bytes(needRam)} RAM`, cls: 'warn' });
      push(
        `One-time transcode: ${t.name}`,
        `${t.dtype} is decoded once from the mapped pages and re-encoded into a bounded ${target} RAM buffer (${bytes(t.srcBytes)} on disk → ${bytes(needRam)} in RAM). Original file stays untouched; RAM total ${bytes(state.transcodedRamBytes)}.`,
        1.8,
      );
    }
  }

  // Step N+1: Demand-paged minor page faults during inference residency
  state.curTensor = -1;
  state.phase = 'fault';
  let totalFaultedBytes = 0;
  let totalFaults = 0;
  for (let i = 0; i < tensors.length; i++) {
    const t = tensors[i];
    if (t.native) {
      const hotRows = Math.max(1, Math.round(4 * faultFrac));
      t.faultedPages = Math.round(t.totalPages * faultFrac);
      totalFaults += t.faultedPages;
      totalFaultedBytes += Math.round(t.srcBytes * faultFrac);
      for (let r = 0; r < 4; r++) {
        state.activePtes[i * 4 + r] = r < hotRows ? 2 : 1;
      }
    }
  }
  state.rssMmapBytes = totalFaultedBytes;
  state.pageFaults = totalFaults;
  state.log.push({
    text: `demand paging: ${totalFaults.toLocaleString()} minor faults → RSS ${bytes(totalFaultedBytes + state.transcodedRamBytes)}`,
    cls: 'hot',
  });
  push(
    'Demand-paged mmap residency (minor page faults)',
    `As nexus-runtime executes attention & MLP kernels across ${(faultFrac * 100).toFixed(0)}% of the active working set, the MMU resolves ${totalFaults.toLocaleString()} minor 4 KiB page faults into physical RSS (${bytes(totalFaultedBytes)} resident mmap + ${bytes(state.transcodedRamBytes)} transcoded RAM). Cold pages remain un-faulted at zero physical RAM cost.`,
    2.6,
  );

  // Final Step: Region-backed NexusFile live inside nexus-runtime
  state.phase = 'ready';
  state.log.push({ text: `NexusFile ready (${cfg.formatTag}) · 0 B disk duplication`, cls: 'good' });
  push(
    'Region-backed NexusFile live in nexus-runtime',
    `NexusFile::from_direct_parts exposes uniform tensor_bytes(name) slices over ${cfg.shards > 1 ? `${cfg.shards} mapped shards` : 'the mapped file'}${state.transcodedRamBytes > 0 ? ' + transcoded RAM buffers' : ''}. Disk duplication = 0 B; active memory footprint = ${bytes(state.rssMmapBytes + state.transcodedRamBytes)} vs ${bytes(diskTotal)} on disk.`,
    2.5,
  );

  return { initial, steps };
}

const COL_X0 = -7.8;
const COL_SPAN = 14.0;

/**
 * Build the 3-tier 3D memmap2 architecture scene graph.
 *
 * @param {object} ctx  `LabPlayer` helper context (`mat`, `lineMat`, `box`, `line`, `label`).
 * @param {object} p    Parameters.
 * @param {string} mode Selected mode.
 * @param {object} sim  Output of `simulate()`.
 * @returns {object}    Mutable view handles animated inside `draw()`.
 */
function build(ctx, p, mode, sim) {
  const root = new THREE.Group();
  ctx.root.add(root);

  const tensors = sim.initial.tensors;
  const nCols = tensors.length;
  const stepX = COL_SPAN / Math.max(1, nCols - 1);
  const shardCount = sim.initial.shards;

  // --- Tier 1 (y = -3.8): On-disk NVMe platter(s) & raw file slabs ---
  const platters = [];
  if (shardCount === 1) {
    const disc = new THREE.Mesh(
      new THREE.CylinderGeometry(8.8, 9.0, 0.28, 48),
      ctx.mat('surface-2', { opacity: 0.45 }),
    );
    disc.position.set(-0.8, -4.45, 0);
    root.add(disc);
    const rim = new THREE.Mesh(
      new THREE.TorusGeometry(8.9, 0.06, 12, 64),
      ctx.mat('border-strong', { opacity: 0.7 }),
    );
    rim.rotation.x = Math.PI / 2;
    rim.position.set(-0.8, -4.3, 0);
    root.add(rim);
    platters.push(disc);
  } else {
    for (let s = 0; s < shardCount; s++) {
      const sx = -5.6 + s * 4.8;
      const disc = new THREE.Mesh(
        new THREE.CylinderGeometry(2.2, 2.3, 0.28, 32),
        ctx.mat('surface-2', { opacity: 0.5 }),
      );
      disc.position.set(sx, -4.45, 0);
      root.add(disc);
      const rim = new THREE.Mesh(
        new THREE.TorusGeometry(2.25, 0.055, 10, 40),
        ctx.mat('cyan', { opacity: 0.55 }),
      );
      rim.rotation.x = Math.PI / 2;
      rim.position.set(sx, -4.3, 0);
      root.add(rim);
      platters.push(disc);
    }
  }

  // Magic-byte header block + nexus-detect scanning torus at left end of disk tier
  const headerSlab = ctx.box(1.1, 0.75, 1.3, 'violet', { opacity: 0.85, edgeColor: 'violet' });
  headerSlab.position.set(-9.5, -3.75, 0);
  root.add(headerSlab);

  const sniffRing = new THREE.Mesh(
    new THREE.TorusGeometry(0.95, 0.065, 12, 36),
    ctx.mat('cyan', { opacity: 0.9, emissive: 0.45 }),
  );
  sniffRing.position.set(-9.5, -3.75, 0);
  root.add(sniffRing);

  // --- Tier 2 (y = 0.0): OS Virtual Memory Page Table (PTE Matrix) ---
  const pteFrame = ctx.box(16.2, 0.22, 4.2, 'accent', { opacity: 0.07, edgeColor: 'accent', edgeOpacity: 0.55 });
  pteFrame.position.set(-0.8, -0.15, 0);
  root.add(pteFrame);

  const ptes = [];
  for (let c = 0; c < nCols; c++) {
    const cx = COL_X0 + c * stepX;
    for (let r = 0; r < 4; r++) {
      const rz = -1.25 + r * 0.84;
      const tile = ctx.box(1.55, 0.18, 0.68, 'border', { opacity: 0.3, edgeColor: 'border-strong', edgeOpacity: 0.5 });
      tile.position.set(cx, 0.0, rz);
      root.add(tile);
      ptes.push(tile);
    }
  }

  // --- Side Transcode Arena (x = +9.4, y = 0.0): Bounded RAM Buffer Vault ---
  const ramVault = new THREE.Mesh(
    new THREE.CylinderGeometry(1.65, 1.65, 3.2, 24, 1, true),
    ctx.mat('amber', { opacity: 0.16, wire: true }),
  );
  ramVault.position.set(9.4, 0.2, 0);
  root.add(ramVault);

  const ramFill = new THREE.Mesh(
    new THREE.CylinderGeometry(1.38, 1.38, 2.8, 24),
    ctx.mat('amber', { opacity: 0.65, emissive: 0.2 }),
  );
  ramFill.position.set(9.4, -1.2, 0);
  ramFill.scale.y = 0.05;
  root.add(ramFill);

  const ramRing = new THREE.Mesh(
    new THREE.TorusGeometry(1.72, 0.055, 10, 36),
    ctx.mat('amber', { opacity: 0.75 }),
  );
  ramRing.rotation.x = Math.PI / 2;
  ramRing.position.set(9.4, 1.8, 0);
  root.add(ramRing);

  // --- Tier 3 (y = +3.6): nexus-runtime Region-Backed Tensor Views & Compute Core ---
  const runtimeCore = new THREE.Mesh(
    new THREE.OctahedronGeometry(0.95, 0),
    ctx.mat('violet', { opacity: 0.8, emissive: 0.35 }),
  );
  runtimeCore.position.set(9.4, 3.9, 0);
  root.add(runtimeCore);

  const runtimeGimbal = new THREE.Mesh(
    new THREE.TorusGeometry(1.38, 0.05, 10, 36),
    ctx.mat('cyan', { opacity: 0.7, emissive: 0.25 }),
  );
  runtimeGimbal.position.set(9.4, 3.9, 0);
  root.add(runtimeGimbal);

  const diskSlabs = [];
  const viewPrisms = [];
  const beamsDiskToPte = [];
  const beamsPteToView = [];
  const beamsToRam = [];
  const packets = [];

  for (let c = 0; c < nCols; c++) {
    const t = tensors[c];
    const cx = COL_X0 + c * stepX;
    const hDisk = clamp(0.45 + (t.srcBytes / 350e6) * 0.7, 0.4, 1.35);

    // On-disk quantized tensor slab
    const slab = ctx.box(1.55, hDisk, 1.35, DTYPE_COLOR[t.dtype], { opacity: 0.8 });
    slab.position.set(cx, -4.15 + hDisk / 2, 0);
    root.add(slab);
    diskSlabs.push({ mesh: slab, cx, topY: -4.15 + hDisk });

    // Top-tier NexusFile tensor view prism (cylindrical tensor descriptor)
    const prism = new THREE.Mesh(
      new THREE.CylinderGeometry(0.62, 0.62, 0.85, 6),
      ctx.mat(DTYPE_COLOR[t.dtype], { opacity: 0.25 }),
    );
    prism.position.set(cx, 3.6, 0);
    const prismEdges = new THREE.LineSegments(
      new THREE.EdgesGeometry(prism.geometry),
      ctx.lineMat('border-strong', 0.65),
    );
    prism.add(prismEdges);
    root.add(prism);
    viewPrisms.push(prism);

    // Vertical projection beams (Disk -> PTE -> TensorView)
    const l1 = ctx.line([[cx, -4.15 + hDisk, 0], [cx, -0.15, 0]], 'green', 0.85);
    l1.visible = false;
    l1.frustumCulled = false;
    root.add(l1);
    beamsDiskToPte.push(l1);

    const l2 = ctx.line([[cx, 0.15, 0], [cx, 3.15, 0]], 'green', 0.85);
    l2.visible = false;
    l2.frustumCulled = false;
    root.add(l2);
    beamsPteToView.push(l2);

    // Detour curve into bounded RAM transcode vault for non-native dtypes
    const lRam = ctx.line([[cx, 0.0, 0], [9.4, 0.2, 0], [cx, 3.3, 0]], 'amber', 0.85);
    lRam.visible = false;
    lRam.frustumCulled = false;
    root.add(lRam);
    beamsToRam.push(lRam);

    // Animated packet cube ascending the projection beam
    const pkt = ctx.box(0.32, 0.32, 0.32, 'cyan', { opacity: 0.95, emissive: 0.55 });
    pkt.visible = false;
    root.add(pkt);
    packets.push(pkt);
  }

  // Spine bus connecting tensor views to nexus-runtime core
  const runtimeBus = ctx.line([[COL_X0, 3.6, 0], [9.4, 3.9, 0]], 'violet', 0.55);
  root.add(runtimeBus);

  // Persistent tier titles
  ctx.label('tierDisk').set('ON-DISK CONTAINER (READ-ONLY)', sim.initial.name, 'title').at(-0.8, -5.55, 1.8).show();
  ctx.label('tierPte').set('OS VIRTUAL MEMORY PAGE TABLE (memmap2)', '4 KiB PTEs · demand-paged', 'title').at(-0.8, 0.85, 2.4).show();
  ctx.label('tierView').set('NEXUS-RUNTIME TENSOR VIEWS', 'NexusFile::from_direct_parts', 'title').at(-0.8, 5.05, 0).show();
  ctx.label('hdrLbl').set('nexus-detect', sim.initial.magicLabel, 'packet').at(-9.5, -2.55, 0.6).show();
  ctx.label('ramLbl').set('TRANSCODE RAM', 'bounded buffer', 'warn').at(9.4, -2.15, 0.8).show();
  ctx.label('coreLbl').set('nexus-runtime', 'tensor_bytes()', 'hot').at(9.4, 5.45, 0).show();

  return {
    root,
    headerSlab,
    sniffRing,
    ptes,
    ramVault,
    ramFill,
    ramRing,
    runtimeCore,
    runtimeGimbal,
    diskSlabs,
    viewPrisms,
    beamsDiskToPte,
    beamsPteToView,
    beamsToRam,
    packets,
  };
}

/**
 * Animate 3D projection beams, page-fault residency glows, and packet pulses.
 */
function draw(view, from, to, k, ctx) {
  const sniffActive = to.phase === 'sniff';
  view.sniffRing.rotation.y = k * Math.PI * 2;
  view.sniffRing.rotation.x = sniffActive ? Math.PI * 0.35 + Math.sin(k * Math.PI * 2) * 0.4 : Math.PI / 2;
  view.sniffRing.scale.setScalar(sniffActive ? 1.12 + 0.12 * Math.sin(k * Math.PI * 4) : 0.9);
  ctx.paint(view.headerSlab, 'violet', { opacity: 0.9, emissive: sniffActive ? 0.5 : 0.1 });

  // Animate virtual memory PTE matrix
  for (let i = 0; i < view.ptes.length; i++) {
    const s = to.activePtes[i] || 0;
    const prevS = from.activePtes[i] || 0;
    const newlyFaulted = s === 2 && prevS !== 2;
    const tile = view.ptes[i];
    if (s === 0) {
      ctx.paint(tile, 'border', { opacity: 0.2 });
      tile.position.y = 0.0;
    } else if (s === 1) {
      ctx.paint(tile, 'cyan', { opacity: 0.45, emissive: 0.05 });
      tile.position.y = 0.0;
    } else if (s === 2) {
      const lift = newlyFaulted ? lerp(0, 0.28, k) : 0.28;
      ctx.paint(tile, 'green', { opacity: 0.9, emissive: 0.35 });
      tile.position.y = lift;
    } else if (s === 3) {
      ctx.paint(tile, 'amber', { opacity: 0.8, emissive: 0.25 });
      tile.position.y = 0.16;
    } else {
      ctx.paint(tile, 'red', { opacity: 0.95, emissive: 0.5 });
      tile.position.y = 0.32;
    }
  }

  // Animate each tensor column
  to.tensors.forEach((t, i) => {
    const active = to.curTensor === i;
    const isZc = t.state === 'zero-copy';
    const isTc = t.state === 'transcoded';
    const isBad = t.state === 'over-cap';
    const baseCol = DTYPE_COLOR[t.dtype] || 'accent';

    // Disk slab highlight
    ctx.paint(view.diskSlabs[i].mesh, isBad ? 'red' : baseCol, {
      opacity: active || isZc || isTc ? 0.95 : 0.55,
      emissive: active ? 0.45 : isBad ? 0.5 : 0,
    });

    // Top NexusFile tensor view prism
    const prism = view.viewPrisms[i];
    const viewReady = isZc || isTc;
    const prismOp = isBad ? 0.85 : viewReady ? (to.phase === 'ready' ? 0.95 : 0.75) : 0.2;
    ctx.paint(prism, isBad ? 'red' : isTc ? 'amber' : baseCol, {
      opacity: Math.round(prismOp * 20) / 20,
      emissive: active || (to.phase === 'fault' && isZc) ? 0.35 : 0.05,
    });
    prism.rotation.y = viewReady ? (to.phase === 'ready' ? k * Math.PI * 0.5 + i * 0.4 : i * 0.4) : 0;

    // Beams
    const showZcBeam = isZc && (to.phase === 'bind' || to.phase === 'fault' || to.phase === 'ready');
    const showTcBeam = isTc && (to.phase === 'bind' || to.phase === 'fault' || to.phase === 'ready');
    view.beamsDiskToPte[i].visible = showZcBeam || showTcBeam || to.phase === 'mmap';
    view.beamsDiskToPte[i].material = ctx.lineMat(isTc ? 'amber' : to.phase === 'fault' ? 'green' : 'cyan', active ? 1 : 0.6);
    view.beamsPteToView[i].visible = showZcBeam;
    view.beamsPteToView[i].material = ctx.lineMat('green', active || to.phase === 'ready' ? 0.95 : 0.55);
    view.beamsToRam[i].visible = showTcBeam || isBad;
    view.beamsToRam[i].material = ctx.lineMat(isBad ? 'red' : 'amber', active ? 1 : 0.65);

    // Animated data packet traveling during active bind or demand-fault pulse
    const pkt = view.packets[i];
    const cx = view.diskSlabs[i].cx;
    if (active && (isZc || isTc)) {
      pkt.visible = true;
      if (isZc) {
        pkt.position.set(cx, lerp(view.diskSlabs[i].topY, 3.3, k), 0);
        ctx.paint(pkt, 'green', { opacity: 0.95, emissive: 0.6 });
      } else {
        const pMid = k < 0.5
          ? [lerp(cx, 9.4, k * 2), lerp(0.0, 0.2, k * 2)]
          : [lerp(9.4, cx, (k - 0.5) * 2), lerp(0.2, 3.3, (k - 0.5) * 2)];
        pkt.position.set(pMid[0], pMid[1], 0.15);
        ctx.paint(pkt, 'amber', { opacity: 0.95, emissive: 0.6 });
      }
    } else if (to.phase === 'fault' && isZc) {
      pkt.visible = true;
      const pulse = (k + i * 0.13) % 1;
      pkt.position.set(cx, lerp(-3.2, 3.2, pulse), 0);
      ctx.paint(pkt, 'green', { opacity: 0.9, emissive: 0.5 });
    } else {
      pkt.visible = false;
    }

    // Staggered column labels (alternating Z/Y to prevent overlap)
    const shortName = t.name.replace('.weight', '').replace('model.', '');
    const statusSub = isBad ? 'OVER CAP' : isTc ? `${t.dtype}→${to.target}` : isZc ? `${t.dtype} · 0-copy` : t.dtype;
    ctx.label(`t-${i}`)
      .set(shortName, `${statusSub} · ${bytes(t.srcBytes)}`, active ? (isBad ? 'bad' : 'hot') : isBad ? 'bad' : 'plain')
      .at(cx, i % 2 === 0 ? -2.35 : -4.85, 0.95)
      .show();

    ctx.label(`va-${i}`)
      .set(hexAddr(t.vaStart), isZc ? `${t.faultedPages ? `${t.faultedPages}p RSS` : 'mapped'}` : isTc ? bytes(t.ramBytes) : '', active ? 'hot' : 'plain')
      .at(cx, i % 2 === 0 ? 4.45 : 2.65, 0.7)
      .show(viewReady || isBad);
  });

  // Bounded RAM transcode cylinder fill
  const maxRef = Math.max(to.capBytes || 1, to.diskTotal * 0.6, 256 * 1024 * 1024);
  const f0 = clamp(from.transcodedRamBytes / maxRef, 0, 1);
  const f1 = clamp(to.transcodedRamBytes / maxRef, 0, 1);
  const fillRatio = lerp(f0, f1, k);
  view.ramFill.visible = fillRatio > 0.005 || to.phase === 'refused';
  view.ramFill.scale.y = Math.max(0.04, fillRatio);
  view.ramFill.position.y = -1.4 + (2.8 * Math.max(0.04, fillRatio)) / 2;
  ctx.paint(view.ramFill, to.phase === 'refused' ? 'red' : 'amber', { opacity: 0.75, emissive: to.phase === 'refused' ? 0.5 : 0.2 });
  ctx.paint(view.ramRing, to.phase === 'refused' ? 'red' : 'amber', { opacity: 0.85, emissive: to.phase === 'refused' ? 0.45 : 0.1 });

  // nexus-runtime core rotation
  const ready = to.phase === 'ready' || to.phase === 'fault';
  ctx.paint(view.runtimeCore, to.phase === 'refused' ? 'red' : ready ? 'green' : 'violet', {
    opacity: ready ? 0.95 : 0.55,
    emissive: ready ? 0.45 : 0.15,
  });
  view.runtimeCore.rotation.y = lerp(0, Math.PI, k);
  view.runtimeGimbal.rotation.x = Math.PI * 0.3 + k * Math.PI;
  view.runtimeGimbal.rotation.y = k * Math.PI * 0.7;

  ctx.label('ramStat')
    .set(to.transcodedRamBytes > 0 ? bytes(to.transcodedRamBytes) : '0 B RAM', to.capBytes ? `cap ${bytes(to.capBytes)}` : 'no cap', to.phase === 'refused' ? 'bad' : to.transcodedRamBytes > 0 ? 'warn' : 'good')
    .at(9.4, 2.25, 0.8)
    .show();

  ctx.label('refusedBanner')
    .set('LOAD REFUSED (FAIL-CLOSED)', to.refusedMsg, 'bad')
    .at(0, 6.2, 0)
    .show(to.phase === 'refused');
}

/**
 * Render structured mathematical formulas, meters, and PTE/tensor tables for the side panel.
 */
function panel(to, from, k) {
  const activeRss = lerp(from.rssMmapBytes + from.transcodedRamBytes, to.rssMmapBytes + to.transcodedRamBytes, k);
  const nativePct = to.diskTotal > 0 ? (to.mappedNativeBytes / to.diskTotal) * 100 : 0;
  const totalScale = Math.max(to.diskTotal, to.capBytes || 0, activeRss) * 1.05;

  const out = [
    {
      kv: [
        ['container', to.name, 'hot'],
        ['direct format', to.formatTag],
        ['magic bytes', to.magicHex],
        ['alignment', `${to.align} B · ${to.shards} shard${to.shards > 1 ? 's' : ''}`],
        ['disk duplication', '0 B (zero-copy)', 'good'],
        ['minor page faults', to.pageFaults ? to.pageFaults.toLocaleString() : '0 (cold PTEs)'],
        ['status', to.phase.toUpperCase(), to.phase === 'refused' ? 'bad' : to.phase === 'ready' ? 'good' : 'hot'],
      ],
    },
    {
      title: 'Physical RSS vs Virtual Size (VSZ)',
      meter: {
        total: totalScale,
        parts: [
          { value: lerp(from.rssMmapBytes, to.rssMmapBytes, k), cls: 'green' },
          { value: lerp(from.transcodedRamBytes, to.transcodedRamBytes, k), cls: 'amber' },
        ],
        marks: [
          { value: to.diskTotal, cls: 'mark2' },
          ...(to.capBytes ? [{ value: to.capBytes, cls: 'mark' }] : []),
        ],
        left: `RSS ${bytes(activeRss)} (${nativePct.toFixed(0)}% native)`,
        right: `VSZ ${bytes(to.vszBytes)}`,
        aria: 'Physical RSS versus virtual mmap projection size',
      },
    },
    {
      title: 'Virtual Address Projection Table',
      table: {
        head: ['tensor', 'dtype', 'VA / mode'],
        rows: to.tensors.map((t, i) => ({
          cells: [
            t.name.replace('.weight', '').slice(0, 18),
            t.dtype,
            t.state === 'zero-copy' ? `${hexAddr(t.vaStart)} (0c)` : t.state === 'transcoded' ? `→${to.target} ${bytes(t.ramBytes)}` : t.state,
          ],
          cls: t.state === 'over-cap' ? 'bad' : i === to.curTensor ? 'hot' : t.state === 'zero-copy' ? 'good' : t.state === 'transcoded' ? 'warn' : 'dim',
        })),
      },
    },
    {
      title: 'Projection & Memory Formulas',
      formula:
        'VA(t) = base_mmap + align_up(hdr_end, A) + off_t\n'
        + 'Bounds: off_t mod A == 0  ∧  off_t + len_t ≤ L_file\n'
        + 'RSS_total = f_fault · Σ_native len_t + Σ_transcode len′_t\n'
        + 'Cap invariant: RAM_transcode + next ≤ cap  (CWE-400)\n'
        + 'Disk_dup = 0 B  (PROT_READ | MAP_PRIVATE)',
    },
    {
      title: 'Loader Audit Trace',
      log: to.log.length ? to.log : [{ text: 'awaiting file open', cls: '' }],
    },
  ];
  if (to.refusedMsg) out.splice(1, 0, { note: to.refusedMsg });
  return out;
}

export default {
  title: 'Zero-Copy memmap2 Virtual-Address Projection',
  camera: { pos: [0.5, 3.4, 24.5], target: [0.2, 0.1, 0], fov: 40 },
  legend: [
    ['violet', 'header / nexus-runtime'],
    ['cyan', 'cold mmap PTE / F16'],
    ['green', 'resident 0-copy / Q4_0'],
    ['accent', 'Q8_0 native'],
    ['amber', 'transcoded RAM / Q6_K'],
    ['orange', 'BF16'],
    ['red', 'cap refusal'],
  ],
  modes: {
    label: 'Source container',
    value: 'gguf',
    options: [
      { id: 'gguf', label: '.gguf v3 (Q8_0 + Q4_0 zero-copy)' },
      { id: 'safetensors', label: '.safetensors (8B len + JSON, F16/BF16)' },
      { id: 'ollama', label: 'Ollama blob manifest (Q4_K / Q6_K)' },
      { id: 'lmstudio', label: 'LM Studio 3-shard split GGUF' },
    ],
  },
  params: [
    { id: 'target', label: 'Transcode target', min: 0, max: 2, step: 1, value: 0, format: (v) => TARGETS[clamp(Math.round(v), 0, 2)] },
    { id: 'cap', label: 'RAM cap', min: 0, max: 1536, step: 128, value: 1024, unit: 'MiB', format: (v) => (v ? `${v} MiB` : 'none') },
    { id: 'faultRate', label: 'Page residency', min: 20, max: 100, step: 10, value: 60, unit: '%' },
  ],
  simulate,
  build,
  draw,
  panel,
};
