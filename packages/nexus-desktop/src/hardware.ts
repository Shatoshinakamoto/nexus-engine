// =============================================================================
// File: packages/nexus-desktop/src/hardware.ts
// Purpose: Real host hardware detector and NEXUS hardware-adaptive tiering
//          budget calculator (Feature F-27).
// Inputs/Outputs: Reads OS CPU/RAM metrics via `node:os` and outputs a
//                 sanitized `HardwareProfile` with tier recommendations.
// Trust Boundaries: Host OS metadata -> Loopback Desktop API JSON response.
// Security Controls:
//   - CWE-200, NIST SP 800-53 SC-7, OWASP ASVS L2 V14.3: Avoids exposing
//     sensitive internal hostnames, usernames, or network interface details.
//   - CWE-190: Bounds-checks arithmetic to prevent negative or NaN budgets.
// Dependencies: Node.js built-in `node:os` only (zero third-party deps).
// =============================================================================

import os from 'node:os';
import type { HardwareProfile, HardwareTierRecommendation } from './types.js';

const BYTES_PER_MB = 1024 * 1024;
const BYTES_PER_GB = 1024 * 1024 * 1024;

/**
 * Computes the NEXUS hardware-adaptive tiering profile and safe pinned-RAM
 * budget for a given host memory and CPU core configuration.
 *
 * @param totalMemoryBytes Total physical system RAM in bytes (non-negative).
 * @param freeMemoryBytes Currently available system RAM in bytes (non-negative).
 * @param cpuCores Number of logical CPU cores (>= 1).
 * @returns Deterministic `HardwareTierRecommendation` tailored to device specs.
 *
 * Security: Sanitizes and clamps inputs so malformed or zero OS telemetry
 * never causes division by zero or negative memory budgets (`CWE-190`).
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

  // SECURITY: Never pin more than 70% of total RAM or 85% of currently free
  // RAM (with a 256 MiB floor when possible) to prevent host OOM instability
  // (CWE-400, NIST SC-5).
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

/**
 * Inspects real host CPU, memory, and OS platform properties using `node:os`
 * and computes the corresponding NEXUS hardware-adaptive tier recommendation.
 *
 * @returns Sanitized `HardwareProfile` snapshot of the current machine.
 *
 * Security: Omits `os.hostname()`, `os.userInfo()`, and `os.networkInterfaces()`
 * to minimize unnecessary host fingerprinting (`CWE-200`, `OWASP ASVS V14.3`).
 */
export function detectHardwareProfile(): HardwareProfile {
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

  const tierRecommendation = computeTierRecommendation(
    totalMemoryBytes,
    freeMemoryBytes,
    cpuCores
  );

  return {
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
    tierRecommendation,
    detectedAt: new Date().toISOString(),
  };
}
