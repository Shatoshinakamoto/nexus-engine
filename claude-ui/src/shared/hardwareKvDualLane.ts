/**
 * File: claude-ui/src/shared/hardwareKvDualLane.ts
 * Purpose: Pure TypeScript model matching `crates/nexus-runtime/src/wave_n10_dual_lane_advisor.rs`:
 *   - Dual-Lane runtime (`FastSingleChat` + `SharedPrefixMultiAgentSwarm`, `4..=64` lightweight
 *     `3B-8B` agents, honest crossover estimator across `1/8/16/64`, `Llama-Blood >= 0.0.30` gate)
 *   - Hardware / Model / KV Advisor (`<8 GB`, `8 GB`, `16 GB`, `24 GB`, `48+ GB` x 7 workloads)
 *     with `FLM-05` `1 GiB` free OS RAM floor and honest 4-bucket KV accounting
 *   - Opt-in `LastKV` (`default_enabled: false`) with exact `(1.81, 2.50)` prefill penalty range
 *     and `suite_d_kl` vision replay drift note
 *   - Explicit guards: Gemma 4 `Q8_0` drift, non-QAT `Q4_0` `0/10` needles, Agnes 3.1 Flash
 *     GGUF-preferred over custom Python plugin (`CWE-94`), and `KVBits` hard quarantine
 *   - Compression Retention Gate rejecting savings-only claims lacking paired `pass@1`
 * Security: pure computation only; zero DOM, network, or shell access (`CCR-1`, `CCR-5`, `CWE-79`).
 */

export const FLM05_FREE_OS_RAM_FLOOR_MIB = 1024;
export const BLOOD_VERSION_MIN = "0.0.30";
export const SWARM_MIN_AGENTS = 4;
export const SWARM_MAX_AGENTS = 64;
export const LAST_KV_PREFILL_PENALTY_RANGE: readonly [number, number] = [1.81, 2.5];

export const WARN_GEMMA4_Q8_DRIFT =
  "Gemma 4 Q8_0 exhibits quantization drift; verify outputs or prefer BF16/F16/QAT checks.";
export const WARN_NON_QAT_Q4_0_NEEDLES =
  "Non-QAT Q4_0 scored 0/10 on needle recall; never use for long_ctx_rag_100k_1m or factual_qa.";
export const WARN_AGNES_FLASH_PLUGIN =
  "Agnes 3.1 Flash carries factual hallucination risk; prefer verified GGUF over custom Python plugin (CWE-94).";
export const WARN_KVBITS_QUARANTINED =
  "KVBits is hard-quarantined (MIT + No-Claude license; zero code vendored or linked).";
export const WARN_FLM05_FLOOR_BREACH =
  "FLM-05 breach: available OS RAM is below the 1 GiB free floor; pause or pick a smaller tier.";
export const NOTE_LAST_KV_SUITE_D_KL =
  "suite_d_kl vision replay drift check required before enabling LastKV on multimodal sessions.";

export type LaneMode = "fast_single_chat" | "shared_prefix_multi_agent_swarm";

export type SwarmWorkload =
  | "web_browsing"
  | "crawling"
  | "video_analysis"
  | "transcript_pulling"
  | "research"
  | "dev_swarm";

export type HardwareTier = "under_8gb" | "gb8" | "gb16" | "gb24" | "gb48_plus";

export type AdvisorWorkload =
  | "fast_chat"
  | "multi_agent_swarm"
  | "long_ctx_rag_100k_1m"
  | "coding"
  | "factual_qa"
  | "web_video_research"
  | "creative_draft";

export const HARDWARE_TIER_RAM_MIB: Record<HardwareTier, number> = {
  under_8gb: 6144,
  gb8: 8192,
  gb16: 16384,
  gb24: 24576,
  gb48_plus: 49152,
};

export interface FourBucketKvAccount {
  weightsBytes: number;
  ssmStateBytes: number;
  hotKvBytes: number;
  coldSsdBytes: number;
}

export interface LaneCrossoverPoint {
  agentCount: number;
  fastLaneTokensRead: number;
  swarmLaneTokensRead: number;
  estimatedReadReductionRatio: number;
  recommendedMode: LaneMode;
  estimatedOnly: true;
}

export interface LlamaBloodCompanionSpec {
  defaultEnabled: boolean;
  bloodVersion: string;
  bloodVersionMin: string;
  requiresLoopbackAuth: boolean;
  requiresDotnetSealCheck: boolean;
}

export interface LastKvProjection {
  defaultEnabled: false;
  enabled: boolean;
  prefillPenaltyMinX: number;
  prefillPenaltyMaxX: number;
  estimatedHotKvSavingsPct: number;
  baselineKv: FourBucketKvAccount;
  projectedKv: FourBucketKvAccount;
  suiteDKlVisionDriftNote: string;
}

export interface AdvisorRequest {
  tier: HardwareTier;
  workload: AdvisorWorkload;
  availableOsRamMib: number;
  requestedQuant?: string;
  requestedModelId?: string;
  enableLastKv?: boolean;
}

export interface AdvisorRecommendation {
  tier: HardwareTier;
  workload: AdvisorWorkload;
  recommendedLane: LaneMode;
  recommendedModelClass: string;
  recommendedQuant: string;
  flm05RamFloorMib: number;
  flm05Ok: boolean;
  maxUsableRamBytes: number;
  kvBuckets: FourBucketKvAccount;
  lastKv: LastKvProjection | null;
  warnings: string[];
}

export type AdvisorResult =
  | { ok: true; recommendation: AdvisorRecommendation }
  | { ok: false; error: string };

const MIB = 1024 * 1024;

function parseExactSemver(raw: string): [number, number, number] | null {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(raw.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareSemver(a: [number, number, number], b: [number, number, number]): number {
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

export function validateLlamaBloodCompanion(
  spec: LlamaBloodCompanionSpec,
): { ok: true } | { ok: false; error: string } {
  if (spec.defaultEnabled) {
    return { ok: false, error: "llama_blood_companion_must_default_disabled" };
  }
  const floor = parseExactSemver(BLOOD_VERSION_MIN);
  const specMin = parseExactSemver(spec.bloodVersionMin);
  const actual = parseExactSemver(spec.bloodVersion);
  if (!floor || !specMin || compareSemver(specMin, floor) < 0) {
    return { ok: false, error: "blood_version_min_cannot_be_below_0_0_30_15_ghsas" };
  }
  if (!actual) {
    return { ok: false, error: "invalid_blood_version_semver" };
  }
  if (compareSemver(actual, specMin) < 0) {
    return { ok: false, error: "blood_version_below_0_0_30_rejected_15_ghsas_affect_lte_0_0_28" };
  }
  if (!spec.requiresLoopbackAuth) {
    return { ok: false, error: "llama_blood_requires_loopback_auth_true" };
  }
  if (!spec.requiresDotnetSealCheck) {
    return { ok: false, error: "llama_blood_requires_dotnet_seal_check_true" };
  }
  return { ok: true };
}

export function estimateStandardLaneCrossover(
  sharedPrefixTokens: number,
  privateSuffixTokens: number,
): LaneCrossoverPoint[] {
  const p = Math.max(0, Math.floor(sharedPrefixTokens));
  const s = Math.max(0, Math.floor(privateSuffixTokens));
  return [1, 8, 16, 64].map((n) => {
    const fast = n * (p + s);
    const swarm = p + n * s;
    const ratio = swarm === 0 ? 1 : fast / swarm;
    const recommendedMode: LaneMode =
      n >= SWARM_MIN_AGENTS && p > 0 && ratio >= 1.25
        ? "shared_prefix_multi_agent_swarm"
        : "fast_single_chat";
    return {
      agentCount: n,
      fastLaneTokensRead: fast,
      swarmLaneTokensRead: swarm,
      estimatedReadReductionRatio: ratio,
      recommendedMode,
      estimatedOnly: true,
    };
  });
}

function isNonQatQ4_0(quantLower: string): boolean {
  return quantLower.includes("q4_0") && !quantLower.includes("qat");
}

function pickTierProfile(
  tier: HardwareTier,
  workload: AdvisorWorkload,
): [string, string, number, number, number, number] {
  if (tier === "under_8gb") {
    if (workload === "multi_agent_swarm") return ["3B-4B shared-prefix", "Q4_K_M", 2200, 64, 384, 512];
    if (workload === "long_ctx_rag_100k_1m") return ["3B-4B hybrid-SSM + disk KV", "Q4_K_M", 2200, 96, 512, 4096];
    if (workload === "factual_qa") return ["3B-4B instruct", "Q4_0_QAT", 2100, 32, 256, 0];
    return ["3B-4B compact", "Q4_K_M", 2200, 32, 256, 256];
  }
  if (tier === "gb8") {
    if (workload === "multi_agent_swarm") return ["3B-4B shared-prefix", "Q4_K_M", 2400, 64, 512, 1024];
    if (workload === "long_ctx_rag_100k_1m") return ["4B-7B hybrid-SSM + SSD KV", "Q4_K_M", 3800, 128, 768, 6144];
    if (workload === "factual_qa") return ["4B-7B instruct", "Q4_K_M", 3600, 48, 384, 0];
    return ["4B-7B balanced", "Q4_K_M", 3800, 48, 512, 512];
  }
  if (tier === "gb16") {
    if (workload === "multi_agent_swarm") return ["3B-8B shared-prefix", "Q4_K_M", 5120, 128, 1024, 2048];
    if (workload === "long_ctx_rag_100k_1m") return ["7B-12B hybrid-SSM + SSD KV", "Q4_K_M", 7168, 192, 1536, 11264];
    if (workload === "factual_qa") return ["8B-12B instruct", "Q8_0", 8192, 64, 768, 0];
    return ["8B-12B balanced", "Q4_K_M", 7168, 64, 1024, 1024];
  }
  if (tier === "gb24") {
    if (workload === "multi_agent_swarm") return ["7B-8B shared-prefix (up to 32 agents)", "Q8_0", 8192, 128, 2048, 4096];
    if (workload === "long_ctx_rag_100k_1m") return ["12B-14B hybrid-SSM + SSD KV", "Q4_K_M", 9216, 256, 3072, 11264];
    if (workload === "factual_qa") return ["12B-14B instruct", "Q8_0", 12288, 96, 1536, 0];
    return ["14B-24B coding/general", "Q4_K_M", 13312, 96, 2048, 2048];
  }
  if (workload === "multi_agent_swarm") return ["8B shared-prefix (up to 64 agents)", "Q8_0", 8192, 256, 4096, 8192];
  if (workload === "long_ctx_rag_100k_1m") return ["24B-32B hybrid-SSM + SSD KV", "Q8_0", 24576, 512, 6144, 16384];
  if (workload === "factual_qa") return ["24B-32B high-precision", "Q8_0", 24576, 128, 3072, 0];
  return ["32B+ workstation", "Q8_0", 26624, 192, 4096, 4096];
}

export function totalFourBucketBytes(kv: FourBucketKvAccount): number {
  return kv.weightsBytes + kv.ssmStateBytes + kv.hotKvBytes + kv.coldSsdBytes;
}

export function recommendHardwareModelKv(req: AdvisorRequest): AdvisorResult {
  const modelLower = (req.requestedModelId ?? "").trim().toLowerCase();
  const quantLower = (req.requestedQuant ?? "").trim().toLowerCase();

  if (modelLower.includes("kvbits") || quantLower.includes("kvbits")) {
    return { ok: false, error: "kvbits_hard_quarantined_mit_no_claude" };
  }
  if (
    (req.workload === "long_ctx_rag_100k_1m" || req.workload === "factual_qa") &&
    isNonQatQ4_0(quantLower)
  ) {
    return { ok: false, error: "non_qat_q4_0_rejected_0_of_10_needles" };
  }

  const [recommendedModelClass, recommendedQuant, wMib, ssmMib, hotMib, coldMib] = pickTierProfile(
    req.tier,
    req.workload,
  );
  const recommendedLane: LaneMode =
    req.workload === "multi_agent_swarm" || req.workload === "web_video_research"
      ? "shared_prefix_multi_agent_swarm"
      : "fast_single_chat";

  const kvBuckets: FourBucketKvAccount = {
    weightsBytes: wMib * MIB,
    ssmStateBytes: ssmMib * MIB,
    hotKvBytes: hotMib * MIB,
    coldSsdBytes: coldMib * MIB,
  };

  const flm05Ok = req.availableOsRamMib >= FLM05_FREE_OS_RAM_FLOOR_MIB;
  const maxUsableRamBytes = Math.max(0, req.availableOsRamMib - FLM05_FREE_OS_RAM_FLOOR_MIB) * MIB;
  const warnings: string[] = [];

  if (!flm05Ok) warnings.push(WARN_FLM05_FLOOR_BREACH);
  if (isNonQatQ4_0(quantLower)) warnings.push(WARN_NON_QAT_Q4_0_NEEDLES);
  if ((modelLower.includes("gemma-4") || modelLower.includes("gemma4")) && (quantLower === "q8_0" || recommendedQuant === "Q8_0")) {
    warnings.push(WARN_GEMMA4_Q8_DRIFT);
  }
  if (modelLower.includes("agnes")) warnings.push(WARN_AGNES_FLASH_PLUGIN);
  if (req.workload === "long_ctx_rag_100k_1m" || req.workload === "factual_qa") {
    warnings.push(WARN_KVBITS_QUARANTINED);
  }

  let lastKv: LastKvProjection | null = null;
  if (req.enableLastKv) {
    const savingsPct =
      req.workload === "long_ctx_rag_100k_1m" ? 55 : req.workload === "web_video_research" ? 45 : 35;
    const projectedHot = Math.floor((kvBuckets.hotKvBytes * (100 - savingsPct)) / 100);
    const spilled = kvBuckets.hotKvBytes - projectedHot;
    warnings.push(NOTE_LAST_KV_SUITE_D_KL);
    lastKv = {
      defaultEnabled: false,
      enabled: true,
      prefillPenaltyMinX: LAST_KV_PREFILL_PENALTY_RANGE[0],
      prefillPenaltyMaxX: LAST_KV_PREFILL_PENALTY_RANGE[1],
      estimatedHotKvSavingsPct: savingsPct,
      baselineKv: kvBuckets,
      projectedKv: {
        weightsBytes: kvBuckets.weightsBytes,
        ssmStateBytes: kvBuckets.ssmStateBytes,
        hotKvBytes: projectedHot,
        coldSsdBytes: kvBuckets.coldSsdBytes + spilled,
      },
      suiteDKlVisionDriftNote: NOTE_LAST_KV_SUITE_D_KL,
    };
  }

  return {
    ok: true,
    recommendation: {
      tier: req.tier,
      workload: req.workload,
      recommendedLane,
      recommendedModelClass,
      recommendedQuant,
      flm05RamFloorMib: FLM05_FREE_OS_RAM_FLOOR_MIB,
      flm05Ok,
      maxUsableRamBytes,
      kvBuckets,
      lastKv,
      warnings,
    },
  };
}

export function evaluateCompressionRetention(input: {
  methodId: string;
  baselinePassAt1Bps?: number;
  compressedPassAt1Bps?: number;
  tokenSavingsBps: number;
  maxAllowedDropBps: number;
}):
  | { ok: true; accepted: boolean; passAt1DropBps: number; reason: string }
  | { ok: false; error: string } {
  if (!input.methodId.trim()) return { ok: false, error: "invalid_compression_method_id" };
  if (input.baselinePassAt1Bps === undefined || input.compressedPassAt1Bps === undefined) {
    return { ok: false, error: "paired_pass_at_1_required_savings_only_rejected" };
  }
  const drop = Math.max(0, input.baselinePassAt1Bps - input.compressedPassAt1Bps);
  if (drop > input.maxAllowedDropBps) {
    return { ok: true, accepted: false, passAt1DropBps: drop, reason: "accuracy_drop_exceeds_threshold" };
  }
  return { ok: true, accepted: true, passAt1DropBps: drop, reason: "retention_within_threshold" };
}
