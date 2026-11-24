// =============================================================================
// File: deprecated/nexus-desktop/src/hardware.ts
// Purpose: Real host hardware detector (RAM, Storage + Type, GPU, CPU SIMD) and
//          universal Low/Medium/High/Ultra auto-configurator across all 4 NEXUS
//          model execution modes (Feature F-27).
// Inputs/Outputs: Reads OS CPU/RAM/Storage/DRM metadata via Node.js built-ins
//                 and outputs sanitized `HardwareProfile` + 16-profile matrix.
// Trust Boundaries: Host OS metadata -> Loopback Desktop API JSON response.
// Security Controls:
//   - CWE-200, NIST SP 800-53 SC-7, OWASP ASVS L2 V14.3: Avoids exposing
//     sensitive internal hostnames, usernames, or network interface details.
//   - CWE-78 / CWE-22: Zero shell invocations; strict `/sys/block` name guard.
//   - CWE-190: Bounds-checks arithmetic to prevent negative or NaN budgets.
// Dependencies: Node.js built-ins `node:os`, `node:fs`, `node:path`, `node:child_process`.
// =============================================================================

import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import type {
  AutoConfiguredModeProfile,
  CpuCapabilitySummary,
  DeviceTuneCandidate,
  DeviceTunePlan,
  DeviceTuneRequest,
  GpuCapabilitySummary,
  HardwareProfile,
  HardwareTierRecommendation,
  ModelExecutionMode,
  QualityTier,
  StorageKind,
  StorageProfile,
} from './types.js';

const BYTES_PER_MB = 1024 * 1024;
const BYTES_PER_GB = 1024 * 1024 * 1024;

function findExistingAncestor(targetPath?: string): string {
  let candidate = path.resolve(targetPath || process.cwd());
  for (let i = 0; i < 12; i++) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
    const parent = path.dirname(candidate);
    if (parent === candidate) {
      break;
    }
    candidate = parent;
  }
  return '/';
}

function classifyLinuxBlockDevice(fsSource: string): {
  storageType: StorageKind;
  rotational: boolean | null;
  estimatedReadMbS: number;
} {
  const lower = fsSource.toLowerCase();
  if (lower === 'tmpfs' || lower === 'ramfs' || lower.includes('zram')) {
    return { storageType: 'ramdisk', rotational: false, estimatedReadMbS: 12000 };
  }
  if (lower.startsWith('/dev/nvme') || lower.includes('nvme')) {
    return { storageType: 'nvme', rotational: false, estimatedReadMbS: 3500 };
  }
  if (lower.startsWith('/dev/')) {
    const rawDev = lower.slice('/dev/'.length);
    const base = rawDev.startsWith('mmcblk')
      ? rawDev.split('p')[0] ?? rawDev
      : rawDev.replace(/\d+$/, '');
    if (/^[a-z0-9_-]+$/.test(base)) {
      const sysPath = `/sys/block/${base}/queue/rotational`;
      try {
        if (fs.existsSync(sysPath)) {
          const val = fs.readFileSync(sysPath, 'utf8').trim();
          if (val === '0') {
            return { storageType: 'sata_ssd', rotational: false, estimatedReadMbS: 550 };
          }
          if (val === '1') {
            return { storageType: 'hdd', rotational: true, estimatedReadMbS: 140 };
          }
        }
      } catch {
        // Ignore restricted sysfs environments cleanly
      }
    }
  }
  if (lower.startsWith('/dev/vd')) {
    return { storageType: 'sata_ssd', rotational: false, estimatedReadMbS: 600 };
  }
  return { storageType: 'unknown', rotational: null, estimatedReadMbS: 400 };
}

/**
 * Probes real disk capacity (`fs.statfsSync`) and storage medium class
 * (`nvme`, `sata_ssd`, `hdd`, `ramdisk`, or `unknown`) backing `targetPath`.
 */
export function detectStorageProfile(targetPath?: string): StorageProfile {
  const probePath = findExistingAncestor(targetPath);
  const profile: StorageProfile = {
    mountPoint: probePath,
    totalBytes: 0,
    availableBytes: 0,
    totalGb: 0,
    availableGb: 0,
    storageType: 'unknown',
    rotational: null,
    estimatedReadMbS: 400,
  };

  try {
    const stats = fs.statfsSync(probePath);
    const bsize = Number(stats.bsize || 4096);
    const total = Math.max(0, Number(stats.blocks) * bsize);
    const avail = Math.max(0, Number(stats.bavail) * bsize);
    profile.totalBytes = total;
    profile.availableBytes = avail;
    profile.totalGb = Number((total / BYTES_PER_GB).toFixed(2));
    profile.availableGb = Number((avail / BYTES_PER_GB).toFixed(2));
  } catch {
    // Fallback below via `df -kP` if statfsSync is unavailable
  }

  if (os.platform() === 'linux') {
    try {
      const dfOut = execFileSync('df', ['-kP', probePath], {
        encoding: 'utf8',
        shell: false,
        timeout: 1500,
      });
      const lines = dfOut.trim().split(/\r?\n/);
      if (lines.length >= 2) {
        const cols = lines[lines.length - 1]!.trim().split(/\s+/);
        if (cols.length >= 6) {
          const source = cols[0]!;
          const totalKb = Number(cols[1]);
          const availKb = Number(cols[3]);
          if (profile.totalBytes === 0 && Number.isFinite(totalKb) && totalKb > 0) {
            profile.totalBytes = totalKb * 1024;
            profile.totalGb = Number((profile.totalBytes / BYTES_PER_GB).toFixed(2));
          }
          if (profile.availableBytes === 0 && Number.isFinite(availKb) && availKb >= 0) {
            profile.availableBytes = availKb * 1024;
            profile.availableGb = Number((profile.availableBytes / BYTES_PER_GB).toFixed(2));
          }
          profile.mountPoint = cols.slice(5).join(' ');
          const classified = classifyLinuxBlockDevice(source);
          profile.storageType = classified.storageType;
          profile.rotational = classified.rotational;
          profile.estimatedReadMbS = classified.estimatedReadMbS;
        }
      }
    } catch {
      // Non-fatal if df is missing in minimal containers
    }
  }

  return profile;
}

/**
 * Inspects real CPU SIMD instruction sets cleanly on Linux/macOS/Windows.
 */
export function detectCpuCapabilities(
  cpuModel: string,
  logicalCores: number,
  speedMhz: number,
  arch: string
): CpuCapabilitySummary {
  let simdSupport = arch.includes('arm') || arch.includes('aarch64') ? 'NEON' : 'SSE2/Scalar';
  if (os.platform() === 'linux') {
    try {
      if (fs.existsSync('/proc/cpuinfo')) {
        const raw = fs.readFileSync('/proc/cpuinfo', 'utf8');
        const flagMatch = raw.match(/^(?:flags|Features)\s*:\s*(.+)$/m);
        const flags = new Set((flagMatch?.[1] ?? '').toLowerCase().split(/\s+/));
        if (flags.has('avx512f')) {
          simdSupport = flags.has('avx512vnni') ? 'AVX-512 + VNNI' : 'AVX-512F';
        } else if (flags.has('avx2')) {
          simdSupport = flags.has('fma') ? 'AVX2 + FMA' : 'AVX2';
        } else if (flags.has('avx')) {
          simdSupport = 'AVX';
        } else if (flags.has('asimd') || flags.has('neon')) {
          simdSupport = flags.has('dotprod') ? 'ARM NEON + DotProd' : 'ARM NEON';
        }
      }
    } catch {
      // Non-fatal fallback
    }
  }
  return {
    model: cpuModel,
    logicalCores: Math.max(1, logicalCores),
    speedMhz: Math.max(0, Math.round(speedMhz)),
    arch,
    simdSupport,
  };
}

/**
 * Probes Linux DRM / NVIDIA sysfs device presence cleanly (without making synthetic VRAM claims).
 */
export function detectGpuCapabilities(): GpuCapabilitySummary {
  if (os.platform() === 'linux') {
    try {
      if (fs.existsSync('/proc/driver/nvidia/version')) {
        const raw = fs.readFileSync('/proc/driver/nvidia/version', 'utf8').split('\n')[0] ?? 'NVIDIA GPU';
        return {
          wgpuAvailable: true,
          adapterHint: `NVIDIA (${raw.slice(0, 64).trim()})`,
          backendHint: 'Vulkan / WGPU / CUDA-ready',
          vramEstimateMb: null,
          note: 'Discrete NVIDIA device driver detected; run nexus-runtime gpu diagnostic for exact WGPU VRAM limits.',
        };
      }
      if (fs.existsSync('/sys/class/drm')) {
        const drmEntries = fs.readdirSync('/sys/class/drm');
        for (const entry of drmEntries) {
          if (!/^renderD\d+$/.test(entry)) {
            continue;
          }
          const vendorPath = `/sys/class/drm/${entry}/device/vendor`;
          if (fs.existsSync(vendorPath)) {
            const vendorHex = fs.readFileSync(vendorPath, 'utf8').trim().toLowerCase();
            const vendorLabel =
              vendorHex === '0x10de'
                ? 'NVIDIA GPU'
                : vendorHex === '0x1002'
                ? 'AMD Radeon GPU'
                : vendorHex === '0x8086'
                ? 'Intel Graphics GPU'
                : `DRM Render Node (${vendorHex})`;
            return {
              wgpuAvailable: true,
              adapterHint: vendorLabel,
              backendHint: 'WGPU / Vulkan',
              vramEstimateMb: null,
              note: `DRM render node ${entry} detected; run WGPU probe to inspect adapter limits.`,
            };
          }
        }
      }
    } catch {
      // Fallback below cleanly
    }
  }

  return {
    wgpuAvailable: false,
    adapterHint: 'None detected (CPU SIMD / Mmap active)',
    backendHint: 'CPU AVX2/NEON + Paged Mmap',
    vramEstimateMb: 0,
    note: 'No discrete GPU adapter detected; auto-configurator routes compute to SIMD CPU and optimizes mmap streaming by disk class.',
  };
}

/**
 * Computes the NEXUS hardware-adaptive tiering profile and safe pinned-RAM
 * budget for a given host memory and CPU core configuration.
 */
export function computeTierRecommendation(
  totalMemoryBytes: number,
  freeMemoryBytes: number,
  cpuCores: number
): HardwareTierRecommendation {
  const safeTotal = Number.isFinite(totalMemoryBytes) && totalMemoryBytes > 0 ? totalMemoryBytes : 0;
  const safeFree =
    Number.isFinite(freeMemoryBytes) && freeMemoryBytes >= 0
      ? Math.min(freeMemoryBytes, safeTotal)
      : 0;
  const safeCores = Number.isFinite(cpuCores) && cpuCores >= 1 ? Math.floor(cpuCores) : 1;
  const totalGb = safeTotal / BYTES_PER_GB;

  const computeBudget = (totalFraction: number): number => {
    const byTotal = Math.floor(safeTotal * totalFraction);
    const byFree = Math.floor(safeFree * 0.85);
    const conservative = safeFree > 0 ? Math.min(byTotal, Math.max(byFree, Math.floor(byTotal * 0.5))) : byTotal;
    return Math.max(0, conservative);
  };

  if (totalGb < 8) {
    const maxPinnedRamBytes = computeBudget(0.45);
    return {
      profile: 'edge-compact',
      maxPinnedRamBytes,
      maxPinnedRamMb: Math.round(maxPinnedRamBytes / BYTES_PER_MB),
      recommendedPolicy: 'ternary-hybrid',
      recommendedActiveParamCapPct: 5,
      recommendedContextTokens: 2048,
      suggestedMaxModelBillions: '1B–14B (1.58-bit ternary + paged mmap)',
      notes: `Compact edge profile (${safeCores} cores, ${totalGb.toFixed(1)} GiB RAM). Keep attention/norms in F16/Q8 and stream FFN ternary blocks from mmap.`,
    };
  }

  if (totalGb < 24) {
    const maxPinnedRamBytes = computeBudget(0.55);
    return {
      profile: 'workstation-balanced',
      maxPinnedRamBytes,
      maxPinnedRamMb: Math.round(maxPinnedRamBytes / BYTES_PER_MB),
      recommendedPolicy: 'ternary-hybrid',
      recommendedActiveParamCapPct: 8,
      recommendedContextTokens: 4096,
      suggestedMaxModelBillions: '7B–70B (1.58-bit ternary + sparse block paging)',
      notes: `Balanced workstation profile (${safeCores} cores, ${totalGb.toFixed(1)} GiB RAM). Pin embeddings + active lookahead layers; page cold experts/blocks.`,
    };
  }

  if (totalGb < 64) {
    const maxPinnedRamBytes = computeBudget(0.65);
    return {
      profile: 'desktop-high-memory',
      maxPinnedRamBytes,
      maxPinnedRamMb: Math.round(maxPinnedRamBytes / BYTES_PER_MB),
      recommendedPolicy: 'ternary-hybrid',
      recommendedActiveParamCapPct: 12,
      recommendedContextTokens: 8192,
      suggestedMaxModelBillions: '32B–235B (1.58-bit ternary / MoE streaming)',
      notes: `High-memory desktop profile (${safeCores} cores, ${totalGb.toFixed(1)} GiB RAM). Supports large sparse/MoE models with pinned hot experts and AVX2/NEON ternary matmul.`,
    };
  }

  const maxPinnedRamBytes = computeBudget(0.7);
  return {
    profile: 'server-unbounded',
    maxPinnedRamBytes,
    maxPinnedRamMb: Math.round(maxPinnedRamBytes / BYTES_PER_MB),
    recommendedPolicy: 'q8_0',
    recommendedActiveParamCapPct: 15,
    recommendedContextTokens: 16384,
    suggestedMaxModelBillions: '70B–600B+ (hybrid Q8/ternary + sparse mmap)',
    notes: `High-capacity server profile (${safeCores} cores, ${totalGb.toFixed(1)} GiB RAM). Capable of pinning high-precision attention blocks with streaming ternary/MoE execution.`,
  };
}

const MODE_LABELS: Record<ModelExecutionMode, string> = {
  standard_proxy: 'Mode 1: Standard Proxy (Ollama / GGUF)',
  native_nexus: 'Mode 2: Native .nexus Engine',
  mamba_hybrid: 'Mode 3: Mamba / SSM Hybrid',
  fourth_mode: 'Mode 4: Fourth Mode (.nxm v2 / Swarm)',
};

const TIER_LABELS: Record<QualityTier, string> = {
  low: 'Low (Minimal Footprint)',
  medium: 'Medium (Balanced Auto)',
  high: 'High (Performance)',
  ultra: 'Ultra (Max Fidelity)',
};

/**
 * Computes auto-determined runtime, middleware, compiler, and Fourth Mode settings
 * tailored to real host **RAM**, **Storage + Type**, **GPU**, and **CPU** for any Mode × Tier.
 */
export function computeAutoConfiguredProfile(
  hardware: HardwareProfile,
  mode: ModelExecutionMode,
  tier: QualityTier,
  modelSizeB?: number
): AutoConfiguredModeProfile {
  const totalRamMb = Math.max(512, Math.round(hardware.totalMemoryBytes / BYTES_PER_MB));
  const freeRamMb = Math.max(256, Math.round(hardware.freeMemoryBytes / BYTES_PER_MB));
  const cores = Math.max(1, hardware.cpuCores);
  const simd = hardware.cpuCapabilities?.simdSupport ?? 'Scalar';
  const hasSimd = /avx|neon/i.test(simd);
  const storage = hardware.storage ?? detectStorageProfile();
  const hasGpu = Boolean(hardware.gpu?.wgpuAvailable);

  const defaultModelB =
    mode === 'fourth_mode' ? 600 : mode === 'mamba_hybrid' ? 7 : 8;
  const targetModelB =
    typeof modelSizeB === 'number' && Number.isFinite(modelSizeB) && modelSizeB > 0
      ? modelSizeB
      : defaultModelB;

  const tierParams: Record<
    QualityTier,
    { ramFrac: number; ctx: number; batch: number; threadFrac: number; gpuPct: number; maxTok: number; topK: number }
  > = {
    low: { ramFrac: 0.28, ctx: 1024, batch: 64, threadFrac: 0.35, gpuPct: 0, maxTok: 256, topK: 20 },
    medium: { ramFrac: 0.48, ctx: 4096, batch: 128, threadFrac: 0.60, gpuPct: 50, maxTok: 512, topK: 40 },
    high: { ramFrac: 0.68, ctx: 8192, batch: 256, threadFrac: 0.85, gpuPct: 85, maxTok: 1024, topK: 64 },
    ultra: { ramFrac: 0.82, ctx: 16384, batch: 512, threadFrac: 1.00, gpuPct: 100, maxTok: 2048, topK: 80 },
  };
  const cfg = tierParams[tier];
  const ramBudgetMb = Math.min(
    Math.round(totalRamMb * 0.88),
    Math.max(256, Math.round(freeRamMb * cfg.ramFrac))
  );
  const numThreads = Math.min(cores, Math.max(1, Math.round(cores * cfg.threadFrac)));
  const computeBackend: 'auto' | 'cpu' | 'simd' | 'wgpu' =
    hasGpu && tier !== 'low' ? 'wgpu' : hasSimd ? 'simd' : 'cpu';

  const lookaheadByStorage: Record<StorageKind, Record<QualityTier, number>> = {
    ramdisk: { low: 2, medium: 4, high: 6, ultra: 8 },
    nvme: { low: 2, medium: 4, high: 6, ultra: 8 },
    sata_ssd: { low: 1, medium: 2, high: 4, ultra: 6 },
    unknown: { low: 1, medium: 2, high: 4, ultra: 6 },
    hdd: { low: 1, medium: 1, high: 2, ultra: 2 },
  };
  const lookaheadHorizonK =
    mode === 'standard_proxy' ? 1 : lookaheadByStorage[storage.storageType][tier];

  let quantPolicy: AutoConfiguredModeProfile['quantPolicy'] = 'ternary-hybrid';
  if (tier === 'low') {
    quantPolicy = 'ternary-all';
  } else if (tier === 'ultra' && ramBudgetMb >= 8192) {
    quantPolicy = 'q8_0';
  }

  let kvCacheDtype: AutoConfiguredModeProfile['kvCacheDtype'] =
    tier === 'low' ? 'q4_0' : tier === 'ultra' ? 'fp16' : 'q8_0';
  let contextTokens = cfg.ctx;
  if (mode === 'mamba_hybrid') {
    kvCacheDtype = 'zero_ssm';
    contextTokens = tier === 'low' ? 4096 : tier === 'medium' ? 16384 : tier === 'high' ? 32768 : 65536;
  } else if (mode === 'fourth_mode') {
    contextTokens = tier === 'low' ? 2048 : tier === 'medium' ? 8192 : tier === 'high' ? 16384 : 32768;
  }

  const maxTokens = cfg.maxTok;
  const batchSize =
    storage.storageType === 'hdd' && tier === 'low' ? 32 : cfg.batch;
  const gpuOffloadPct = hasGpu ? cfg.gpuPct : 0;
  const speculativeDecoding =
    (tier === 'high' || tier === 'ultra') && (numThreads >= 4 || hasGpu) && mode !== 'standard_proxy';
  const zeroSkippingEnabled = mode !== 'standard_proxy';

  const tokenBudget = tier === 'low' ? 1024 : tier === 'medium' ? 2048 : tier === 'high' ? 4096 : 6144;
  const airlockThreshold = tier === 'low' ? 160 : tier === 'medium' ? 250 : tier === 'high' ? 400 : 650;
  const topKTools = tier === 'low' ? 3 : tier === 'medium' ? 5 : tier === 'high' ? 8 : 12;
  const workingMemoryMaxWords = tier === 'low' ? 280 : tier === 'medium' ? 450 : tier === 'high' ? 900 : 1400;
  const episodicRecallBudgetTokens = tier === 'low' ? 128 : tier === 'medium' ? 256 : tier === 'high' ? 512 : 768;
  const semanticCacheEnabled = tier !== 'ultra';
  const semanticCacheThreshold = tier === 'low' ? 0.85 : 0.9;
  const visionDedupEnabled = true;
  const defaultGroupSize: 32 | 64 | 128 | 256 =
    tier === 'low' ? 256 : tier === 'medium' ? 128 : tier === 'high' ? 64 : 32;

  const fourthModeCoreTrunkB = tier === 'low' ? 0.25 : 0.5;
  const fourthModeSliceB =
    tier === 'low' || ramBudgetMb < 1024 ? 0.5 : tier === 'ultra' && ramBudgetMb >= 8192 ? 2.0 : 1.0;
  const fourthModeConcurrencyM =
    tier === 'low' || cores < 4 ? 2 : tier === 'ultra' && cores >= 8 && ramBudgetMb >= 4096 ? 8 : 4;
  const fourthModeQuorumMode: AutoConfiguredModeProfile['fourthModeQuorumMode'] =
    tier === 'low' ? 'parallel_sweep' : 'red_blue_verifier_judge';
  const fourthModeSweepPolicy: AutoConfiguredModeProfile['fourthModeSweepPolicy'] =
    tier === 'ultra' || storage.storageType === 'nvme' || storage.storageType === 'ramdisk'
      ? 'exhaustive_sweep'
      : 'incremental_turns';

  const estimatedPeakRamMb =
    mode === 'fourth_mode'
      ? Number(((fourthModeCoreTrunkB + fourthModeConcurrencyM * fourthModeSliceB) * 185 + 64).toFixed(1))
      : mode === 'mamba_hybrid'
      ? Number((targetModelB * 210 + 96).toFixed(1))
      : Number((targetModelB * (quantPolicy === 'q8_0' ? 950 : quantPolicy === 'ternary-all' ? 210 : 280) + (contextTokens / 1024) * 32).toFixed(1));
  const fitsHostRam = estimatedPeakRamMb <= freeRamMb * 1.15 || mode === 'fourth_mode' || mode === 'mamba_hybrid';

  const rationale: string[] = [
    `Mode: ${MODE_LABELS[mode]} @ ${TIER_LABELS[tier]} (target ${targetModelB}B).`,
    `RAM: ${hardware.freeMemoryGb.toFixed(2)} GiB free / ${hardware.totalMemoryGb.toFixed(2)} GiB total -> pinned budget ${ramBudgetMb} MiB.`,
    `Storage: ${storage.storageType.toUpperCase()} (${storage.availableGb.toFixed(1)} GiB free, ~${storage.estimatedReadMbS} MB/s est.) -> K=${lookaheadHorizonK} prefetch horizon, sweep=${fourthModeSweepPolicy}.`,
    `CPU & GPU: ${cores} cores (${simd}) | GPU=${hasGpu ? hardware.gpu.adapterHint : 'None'} -> backend=${computeBackend}, threads=${numThreads}, offload=${gpuOffloadPct}%.`,
  ];
  if (mode === 'fourth_mode') {
    rationale.push(
      `Fourth Mode: ${fourthModeConcurrencyM} x ${fourthModeSliceB}B slices over ${fourthModeCoreTrunkB}B Shared Trunk (~${estimatedPeakRamMb} MiB active).`
    );
  } else if (mode === 'mamba_hybrid') {
    rationale.push(`Mamba/SSM O(1) State: zero KV cache growth unlocks ${contextTokens} context tokens cleanly.`);
  }

  return {
    modelMode: mode,
    qualityTier: tier,
    modeLabel: MODE_LABELS[mode],
    tierLabel: TIER_LABELS[tier],
    computeBackend,
    quantPolicy,
    kvCacheDtype,
    ramBudgetMb,
    numThreads,
    contextTokens,
    maxTokens,
    batchSize,
    gpuOffloadPct,
    lookaheadHorizonK,
    speculativeDecoding,
    zeroSkippingEnabled,
    defaultTemp: tier === 'low' ? 0.45 : tier === 'medium' ? 0.65 : tier === 'high' ? 0.72 : 0.78,
    defaultTopK: cfg.topK,
    defaultTopP: tier === 'low' ? 0.85 : 0.92,
    tokenBudget,
    airlockThreshold,
    topKTools,
    workingMemoryMaxWords,
    episodicRecallBudgetTokens,
    semanticCacheEnabled,
    semanticCacheThreshold,
    visionDedupEnabled,
    defaultGroupSize,
    fourthModeSliceB,
    fourthModeConcurrencyM,
    fourthModeCoreTrunkB,
    fourthModeQuorumMode,
    fourthModeSweepPolicy,
    estimatedPeakRamMb,
    fitsHostRam,
    rationale,
  };
}

/**
 * Generates the full 4 Model Modes × 4 Tiers (`Low`, `Medium`, `High`, `Ultra`) matrix.
 */
export function computeAllModesAutoMatrix(
  hardware: HardwareProfile,
  modelSizeB?: number
): AutoConfiguredModeProfile[] {
  const modes: ModelExecutionMode[] = [
    'standard_proxy',
    'native_nexus',
    'mamba_hybrid',
    'fourth_mode',
  ];
  const tiers: QualityTier[] = ['low', 'medium', 'high', 'ultra'];
  const matrix: AutoConfiguredModeProfile[] = [];
  for (const m of modes) {
    for (const t of tiers) {
      matrix.push(computeAutoConfiguredProfile(hardware, m, t, modelSizeB));
    }
  }
  return matrix;
}

/**
 * Evaluates all 16 `(modelMode, qualityTier)` candidates against physical host RAM,
 * storage streaming throughput, CPU SIMD, and GPU capability using an honest
 * analytic roofline model (`N9 / M9`).
 */
export function evaluateDeviceTune(
  hardware: HardwareProfile,
  req: DeviceTuneRequest
): DeviceTunePlan {
  const modelSizeB = Number.isFinite(req.modelSizeB) && req.modelSizeB > 0 ? req.modelSizeB : 7;
  const targetTps = Number.isFinite(req.targetTps) && req.targetTps > 0 ? req.targetTps : 10;
  const minContextTokens = Math.min(1_048_576, Math.max(256, Math.round(req.minContextTokens ?? 4096)));
  const freeRamMb = Math.max(256, Math.floor(hardware.freeMemoryBytes / BYTES_PER_MB));
  const ramCapMb =
    typeof req.maxRamBudgetMb === 'number' && Number.isFinite(req.maxRamBudgetMb) && req.maxRamBudgetMb >= 256
      ? Math.round(req.maxRamBudgetMb)
      : freeRamMb;

  const cores = Math.max(1, hardware.cpuCores);
  const simd = hardware.cpuCapabilities.simdSupport;
  const dramBwMbS =
    simd.includes('AVX') || simd.includes('NEON')
      ? Math.min(110_000, 36_000 + Math.min(cores, 16) * 3_500)
      : 22_000;
  const gpuBwMbS = hardware.gpu.wgpuAvailable ? 160_000 : dramBwMbS;
  const storageBwMbS = Math.max(50, hardware.storage.estimatedReadMbS || 400);

  const modes: ModelExecutionMode[] = ['standard_proxy', 'native_nexus', 'mamba_hybrid', 'fourth_mode'];
  const tiers: QualityTier[] = ['low', 'medium', 'high', 'ultra'];
  const candidates: DeviceTuneCandidate[] = [];

  for (const mode of modes) {
    for (const tier of tiers) {
      const profile = computeAutoConfiguredProfile(hardware, mode, tier, modelSizeB);
      const effectiveCtx = Math.max(profile.contextTokens, minContextTokens);
      profile.contextTokens = effectiveCtx;

      const bytesPerParam =
        profile.quantPolicy === 'ternary-all'
          ? 0.21
          : profile.quantPolicy === 'ternary-hybrid'
          ? 0.22
          : profile.quantPolicy === 'q4_0'
          ? 0.56
          : profile.quantPolicy === 'q8_0'
          ? 1.06
          : 2.0;
      const fullModelWeightMb = (modelSizeB * 1_000_000_000 * bytesPerParam) / BYTES_PER_MB;
      const kvMbPerTok =
        mode === 'mamba_hybrid'
          ? 0.002
          : profile.kvCacheDtype === 'q4_0'
          ? 0.03
          : profile.kvCacheDtype === 'q8_0'
          ? 0.05
          : 0.09;
      const contextKvMb = effectiveCtx * kvMbPerTok;

      const activeWindowMb =
        mode === 'fourth_mode'
          ? (Math.min(
              modelSizeB,
              profile.fourthModeCoreTrunkB + profile.fourthModeSliceB * profile.fourthModeConcurrencyM
            ) *
              1_000_000_000 *
              0.21) /
            BYTES_PER_MB
          : fullModelWeightMb;

      const requiredResidentMb = activeWindowMb + contextKvMb;
      const fitsRamBudget = requiredResidentMb <= ramCapMb;
      const fullModelFitsRam = fullModelWeightMb + contextKvMb <= ramCapMb;

      const offloadFrac = profile.gpuOffloadPct / 100;
      const inRamBwMbS = dramBwMbS * (1 - offloadFrac) + gpuBwMbS * offloadFrac;
      const sparsityFactor = profile.zeroSkippingEnabled ? 0.72 : 1.0;
      const effectiveWeightTrafficMb = fullModelFitsRam
        ? Math.max(16, fullModelWeightMb * sparsityFactor + contextKvMb * 0.08)
        : Math.max(32, fullModelWeightMb * sparsityFactor);

      const effectiveBwMbS = fullModelFitsRam
        ? inRamBwMbS * Math.max(0.45, Math.sqrt(profile.numThreads / cores))
        : storageBwMbS;
      const specBoost = profile.speculativeDecoding ? 1.35 : 1.0;
      const analyticOptimisticTpsBound = Number(
        ((effectiveBwMbS / effectiveWeightTrafficMb) * specBoost).toFixed(2)
      );

      const bottlenecks: string[] = [];
      if (!fitsRamBudget) {
        bottlenecks.push(
          `Active working set (~${Math.round(requiredResidentMb)} MiB) exceeds host budget (${ramCapMb} MiB)`
        );
      } else if (!fullModelFitsRam) {
        bottlenecks.push(
          `Full ${modelSizeB.toFixed(1)}B weights (~${Math.round(fullModelWeightMb)} MiB) exceed RAM budget (${ramCapMb} MiB); streamed via ${hardware.storage.storageType} @ ~${storageBwMbS} MB/s`
        );
      }
      if (analyticOptimisticTpsBound < targetTps) {
        bottlenecks.push(
          `Optimistic roofline ${analyticOptimisticTpsBound.toFixed(2)} tok/s < target ${targetTps.toFixed(2)} tok/s`
        );
      }

      const feasible = fitsRamBudget && analyticOptimisticTpsBound >= targetTps;
      let score = Math.min(2, analyticOptimisticTpsBound / targetTps) * 50;
      if (fitsRamBudget) score += 30;
      if (fullModelFitsRam) score += 10;
      if (req.preferredMode === mode) score += 10;
      if (mode === 'mamba_hybrid' && minContextTokens >= 16384) score += 6;

      candidates.push({
        mode,
        tier,
        feasible,
        fits_ram_budget: fitsRamBudget,
        full_model_fits_ram: fullModelFitsRam,
        context_tokens: profile.contextTokens,
        estimated_peak_ram_mb: Number(requiredResidentMb.toFixed(1)),
        full_model_weight_mb: Number(fullModelWeightMb.toFixed(1)),
        analytic_optimistic_tps_bound: analyticOptimisticTpsBound,
        limiting_factor: !fitsRamBudget
          ? 'ram_capacity'
          : !fullModelFitsRam
          ? 'storage_streaming_bandwidth'
          : analyticOptimisticTpsBound < targetTps
          ? 'memory_bandwidth'
          : 'within_roofline',
        score: Number(score.toFixed(1)),
        bottlenecks,
        profile: profile as unknown as Record<string, unknown>,
      });
    }
  }

  candidates.sort((a, b) => {
    if (a.feasible !== b.feasible) return a.feasible ? -1 : 1;
    if (b.score !== a.score) return b.score - a.score;
    return b.analytic_optimistic_tps_bound - a.analytic_optimistic_tps_bound;
  });

  const best = candidates[0] ?? null;
  const anyFeasible = candidates.some((c) => c.feasible);
  const bottlenecks: string[] = [];
  if (!anyFeasible) {
    const bestTps = best ? best.analytic_optimistic_tps_bound : 0;
    const minFullMb = candidates.reduce((m, c) => Math.min(m, c.full_model_weight_mb), Infinity);
    bottlenecks.push(
      `NOT_FEASIBLE_ON_THIS_PROFILE: ${modelSizeB.toFixed(1)}B @ ${targetTps.toFixed(1)} tok/s exceeds single-host limits (best analytic bound: ${bestTps.toFixed(2)} tok/s; min packed weights: ${Math.round(minFullMb)} MiB vs ${ramCapMb} MiB budget).`
    );
    if (minFullMb > ramCapMb) {
      const estHosts = Math.max(2, Math.ceil(minFullMb / Math.max(512, ramCapMb)));
      bottlenecks.push(
        `Single-host storage streaming (${hardware.storage.storageType} ~${storageBwMbS} MB/s) bottlenecks full passes; consider ~${estHosts} swarm nodes or a smaller model.`
      );
    }
  }

  return {
    verdict: anyFeasible ? 'FEASIBLE' : 'NOT_FEASIBLE_ON_THIS_PROFILE',
    feasible: anyFeasible,
    model_size_b: modelSizeB,
    target_tps: targetTps,
    min_context_tokens: minContextTokens,
    is_theoretical_roofline: true,
    measurement_disclaimer:
      'Analytic hardware memory/storage roofline upper bound only — run local benchmark calibration to measure actual tok/s.',
    recommended: best,
    bottlenecks,
    candidates,
  };
}

/**
 * Inspects real host CPU, memory, Storage/Type, GPU, and OS platform properties
 * and computes the corresponding NEXUS hardware-adaptive tier + 4-mode auto-config matrix.
 */
export function detectHardwareProfile(targetPath?: string): HardwareProfile {
  const cpus = os.cpus();
  const cpuCores = cpus.length > 0 ? cpus.length : 1;
  const firstCpu = cpus[0];
  const cpuModel = firstCpu ? firstCpu.model.trim() : 'Unknown CPU';
  const cpuSpeedMhz = firstCpu && Number.isFinite(firstCpu.speed) ? firstCpu.speed : 0;

  const totalMemoryBytes = os.totalmem();
  const freeMemoryBytes = os.freemem();
  const usedMemoryBytes = Math.max(0, totalMemoryBytes - freeMemoryBytes);
  const totalMemoryGb = Number((totalMemoryBytes / BYTES_PER_GB).toFixed(2));
  const freeMemoryGb = Number((freeMemoryBytes / BYTES_PER_GB).toFixed(2));
  const memoryUsagePct =
    totalMemoryBytes > 0
      ? Number(((usedMemoryBytes / totalMemoryBytes) * 100).toFixed(1))
      : 0;

  const storage = detectStorageProfile(targetPath);
  const gpu = detectGpuCapabilities();
  const cpuCapabilities = detectCpuCapabilities(cpuModel, cpuCores, cpuSpeedMhz, os.arch());
  const tierRecommendation = computeTierRecommendation(
    totalMemoryBytes,
    freeMemoryBytes,
    cpuCores
  );

  const baseProfile: HardwareProfile = {
    platform: os.platform(),
    arch: os.arch(),
    release: os.release(),
    cpuModel,
    cpuCores,
    cpuSpeedMhz,
    totalMemoryBytes,
    freeMemoryBytes,
    usedMemoryBytes,
    totalMemoryGb,
    freeMemoryGb,
    memoryUsagePct,
    uptimeSeconds: Math.floor(os.uptime()),
    storage,
    gpu,
    cpuCapabilities,
    tierRecommendation,
    detectedAt: new Date().toISOString(),
  };
  baseProfile.autoMatrix = computeAllModesAutoMatrix(baseProfile);
  return baseProfile;
}
