// =============================================================================
// File: deprecated/nexus-desktop/src/types.ts
// Purpose: Shared TypeScript interfaces for the NexusEngineLLM Desktop Studio
//          server, hardware profiler, model aggregator, converter, and
//          comparative benchmark runner (Feature F-27).
// Inputs/Outputs: Pure type definitions imported across desktop server modules.
// Trust Boundaries: Defines validated DTO shapes crossing the loopback HTTP API
//                   boundary between browser UI and local NEXUS services.
// Security Controls:
//   - CWE-20, OWASP ASVS L2 V5.1: Narrow union allow-lists for quantization
//     policies, model sources, and benchmark execution modes.
//   - CWE-918, NIST SP 800-53 SC-7: Strongly typed loopback endpoint config.
// Dependencies: None (TypeScript type-only module).
// =============================================================================

/**
 * Configuration options accepted by `createDesktopServer` and `startDesktopServer`.
 *
 * Security: All host and upstream URL fields are validated against strict
 * loopback allow-lists before binding or proxying (`CWE-918`, `NIST SC-7`).
 */
export interface DesktopServerOptions {
  /** Loopback bind address (default: `127.0.0.1`). */
  host?: string;
  /** Listening TCP port (`0` selects an ephemeral OS port; default: `11438`). */
  port?: number;
  /** Loopback URL of `nexus-proxy` (default: `http://127.0.0.1:11435`). */
  proxyUrl?: string;
  /** Loopback URL of native `.nexus` runtime `nexus-runtime` (default: `http://127.0.0.1:11436`). */
  runtimeUrl?: string;
  /** Loopback URL of local Ollama daemon (default: `http://127.0.0.1:11434`). */
  ollamaUrl?: string;
  /** Local directory scanned for `.nexus` model files and converter outputs. */
  modelsDir?: string;
  /** Directory containing static Studio Web-UI assets (`index.html`, `styles.css`, `app.js`). */
  publicDir?: string;
  /** Monorepo root path used to locate compiled binaries (`nexus-ollama`, `baseline-runner`). */
  repoRoot?: string;
  /** Upstream request timeout in milliseconds for non-streaming probes (default: `3000`). */
  probeTimeoutMs?: number;
  /** Maximum execution timeout in milliseconds for model compilation subprocesses (default: `600000`). */
  convertTimeoutMs?: number;
  /** Maximum accepted request payload size in bytes (default: `16 MiB` for vision images). */
  maxBodyBytes?: number;
  /** Directory where Studio persists validated loopback configuration settings (default: `~/.nexus-studio`). */
  dataDir?: string;
}

/** Fully resolved and validated desktop server configuration. */
export interface ResolvedDesktopConfig {
  host: string;
  port: number;
  proxyUrl: URL;
  runtimeUrl: URL;
  ollamaUrl: URL;
  modelsDir: string;
  publicDir: string;
  repoRoot: string;
  probeTimeoutMs: number;
  convertTimeoutMs: number;
  maxBodyBytes: number;
  dataDir: string;
  settingsFile: string;
}

/** NEXUS hardware-adaptive tier profile classification. */
export type HardwareTierName =
  | 'edge-compact'
  | 'workstation-balanced'
  | 'desktop-high-memory'
  | 'server-unbounded';

/** Allowed quantization policies for `.nexus` model compilation (`CWE-20`). */
export type QuantPolicy = 'ternary-hybrid' | 'ternary-all' | 'q8_0' | 'q4_0' | 'f16';

/** Allowed source formats for `.nexus` model conversion (`CWE-20`). */
export type ModelSourceKind = 'auto' | 'ollama' | 'gguf' | 'safetensors' | 'mamba';

/** Allowed execution modes for the comparative benchmark runner (`CWE-20`). */
export type BenchmarkMode = 'mock' | 'live';

/** Detected disk / storage tier backing `.nexus` mmap streaming. */
export type StorageKind = 'nvme' | 'sata_ssd' | 'hdd' | 'ramdisk' | 'unknown';

/** Real storage capacity and media classification backing `modelsDir`. */
export interface StorageProfile {
  mountPoint: string;
  totalBytes: number;
  availableBytes: number;
  totalGb: number;
  availableGb: number;
  storageType: StorageKind;
  rotational: boolean | null;
  estimatedReadMbS: number;
}

/** GPU / WebGPU capability summary reported on the local host. */
export interface GpuCapabilitySummary {
  wgpuAvailable: boolean;
  adapterHint: string;
  backendHint: string;
  vramEstimateMb: number | null;
  note: string;
}

/** CPU instruction set & core capability summary. */
export interface CpuCapabilitySummary {
  model: string;
  logicalCores: number;
  speedMhz: number;
  arch: string;
  simdSupport: string;
}

/** All 4 supported NEXUS execution modes where Low-Ultra auto-tuning applies. */
export type ModelExecutionMode =
  | 'standard_proxy'
  | 'native_nexus'
  | 'mamba_hybrid'
  | 'fourth_mode';

/** Universal end-user quality/performance preset tiers across all 4 model modes. */
export type QualityTier = 'low' | 'medium' | 'high' | 'ultra';

/** Hardware-adaptive tiering recommendation derived from host CPU and RAM. */
export interface HardwareTierRecommendation {
  profile: HardwareTierName;
  maxPinnedRamBytes: number;
  maxPinnedRamMb: number;
  recommendedPolicy: QuantPolicy;
  recommendedActiveParamCapPct: number;
  recommendedContextTokens: number;
  suggestedMaxModelBillions: string;
  notes: string;
}

/** Auto-determined configuration tailored to host RAM, Storage/Type, GPU, and CPU. */
export interface AutoConfiguredModeProfile {
  modelMode: ModelExecutionMode;
  qualityTier: QualityTier;
  modeLabel: string;
  tierLabel: string;
  computeBackend: 'auto' | 'cpu' | 'simd' | 'wgpu';
  quantPolicy: QuantPolicy;
  kvCacheDtype: 'fp16' | 'q8_0' | 'q4_0' | 'zero_ssm';
  ramBudgetMb: number;
  numThreads: number;
  contextTokens: number;
  maxTokens: number;
  batchSize: number;
  gpuOffloadPct: number;
  lookaheadHorizonK: number;
  speculativeDecoding: boolean;
  zeroSkippingEnabled: boolean;
  defaultTemp: number;
  defaultTopK: number;
  defaultTopP: number;
  tokenBudget: number;
  airlockThreshold: number;
  topKTools: number;
  workingMemoryMaxWords: number;
  episodicRecallBudgetTokens: number;
  semanticCacheEnabled: boolean;
  semanticCacheThreshold: number;
  visionDedupEnabled: boolean;
  defaultGroupSize: 32 | 64 | 128 | 256;
  fourthModeSliceB: number;
  fourthModeConcurrencyM: number;
  fourthModeCoreTrunkB: number;
  fourthModeQuorumMode: string;
  fourthModeSweepPolicy: 'incremental_turns' | 'exhaustive_sweep';
  estimatedPeakRamMb: number;
  fitsHostRam: boolean;
  rationale: string[];
}

/** Verdict returned by N9/M9 analytic roofline device tuner (`CWE-840`). */
export type TuneVerdict = 'FEASIBLE' | 'NOT_FEASIBLE_ON_THIS_PROFILE';

/** Request parameters for `POST /api/desktop/tune-for-device`. */
export interface DeviceTuneRequest {
  modelSizeB: number;
  targetTps: number;
  minContextTokens?: number;
  preferredMode?: ModelExecutionMode;
  maxRamBudgetMb?: number;
  apply?: boolean;
}

/** Candidate execution profile scored by analytic device tuner. */
export interface DeviceTuneCandidate {
  mode: ModelExecutionMode;
  tier: QualityTier;
  feasible: boolean;
  fits_ram_budget: boolean;
  full_model_fits_ram: boolean;
  context_tokens: number;
  estimated_peak_ram_mb: number;
  full_model_weight_mb: number;
  analytic_optimistic_tps_bound: number;
  limiting_factor: string;
  score: number;
  bottlenecks: string[];
  profile: Record<string, unknown>;
}

/** Analytic device-tuning plan returned by `/v1/nexus/tune-for-device` & `/api/desktop/tune-for-device`. */
export interface DeviceTunePlan {
  verdict: TuneVerdict;
  feasible: boolean;
  model_size_b: number;
  target_tps: number;
  min_context_tokens: number;
  is_theoretical_roofline: boolean;
  measurement_disclaimer: string;
  recommended: DeviceTuneCandidate | null;
  bottlenecks: string[];
  candidates: DeviceTuneCandidate[];
}

/** Host machine hardware profile reported by `GET /api/desktop/hardware`. */
export interface HardwareProfile {
  platform: string;
  arch: string;
  release: string;
  cpuModel: string;
  cpuCores: number;
  cpuSpeedMhz: number;
  totalMemoryBytes: number;
  freeMemoryBytes: number;
  usedMemoryBytes: number;
  totalMemoryGb: number;
  freeMemoryGb: number;
  memoryUsagePct: number;
  uptimeSeconds: number;
  storage: StorageProfile;
  gpu: GpuCapabilitySummary;
  cpuCapabilities: CpuCapabilitySummary;
  autoMatrix?: AutoConfiguredModeProfile[];
  tierRecommendation: HardwareTierRecommendation;
  detectedAt: string;
}

/** Live connectivity probe result for a local NEXUS / Ollama backend service. */
export interface ServiceProbeResult {
  name: 'nexus-proxy' | 'nexus-runtime' | 'ollama';
  url: string;
  online: boolean;
  latencyMs: number;
  statusCode: number | null;
  error: string | null;
  details: Record<string, unknown> | null;
}

/** Response payload for `GET /api/desktop/health`. */
export interface DesktopHealthResponse {
  status: 'ok';
  service: 'nexus-desktop';
  version: string;
  timestamp: string;
  bind: {
    host: string;
    port: number;
  };
  services: {
    nexusProxy: ServiceProbeResult;
    nexusRuntime: ServiceProbeResult;
    ollama: ServiceProbeResult;
  };
}

/** Unified model record aggregated across Ollama, `nexus-runtime`, and local `.nexus` files. */
export interface DiscoveredModel {
  id: string;
  name: string;
  source: 'ollama' | 'nexus-runtime' | 'local-file';
  format: string;
  sizeBytes: number | null;
  modifiedAt: string | null;
  path: string | null;
  architecture: string | null;
  quantization: string | null;
  capabilities: string[];
}

/** Response payload for `GET /api/desktop/models`. */
export interface ModelsResponse {
  models: DiscoveredModel[];
  sources: {
    ollamaOnline: boolean;
    runtimeOnline: boolean;
    localFilesScanned: number;
  };
  modelsDir: string;
  timestamp: string;
}

/** Request payload for `POST /api/desktop/convert`. */
export interface ConvertRequest {
  source: string;
  sourceKind?: ModelSourceKind;
  outputName?: string;
  policy?: QuantPolicy;
  groupSize?: number;
  verifyDigest?: boolean;
  dryRun?: boolean;
}

/** Response payload for `POST /api/desktop/convert`. */
export interface ConvertResponse {
  ok: boolean;
  dryRun: boolean;
  binaryFound: boolean;
  binaryPath: string | null;
  command: string[];
  outputPath: string;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  parsedMetrics: Record<string, unknown> | null;
  error: string | null;
  hint: string | null;
}

/** Request payload for `POST /api/desktop/benchmark`. */
export interface BenchmarkRequest {
  mode?: BenchmarkMode;
  model?: string;
  endpoints?: Array<{ service: 'ollama' | 'proxy' | 'runtime'; model: string }>;
  prompt?: string;
  tokens?: number;
  warmups?: number;
  repetitions?: number;
  /** Optional per-request worker deadline; not a whole-run deadline. */
  requestDeadlineSeconds?: number;
  /** Compare server-reported catalog fields; not identity verification. */
  requireStableCatalog?: boolean;
  /** Require matching reported response model names; not identity verification. */
  requireResponseModel?: boolean;
}

/** Response payload for `POST /api/desktop/benchmark`. */
export interface BenchmarkRunResponse {
  ok: boolean;
  mode: BenchmarkMode;
  runnerPath: string;
  durationMs: number;
  report: Record<string, unknown> | null;
  stdout: string;
  stderr: string;
  error: string | null;
}

  /** Allowed UI color themes for Desktop Studio (`CWE-20`). */
export type StudioTheme = 'dark' | 'midnight' | 'emerald' | 'nord' | 'contrast' | 'light';

/** Allowed UI accent palette tokens (`CWE-20`). */
export type AccentColor = 'cyan' | 'violet' | 'emerald' | 'amber' | 'rose';

/** Allowed UI density/scale zoom percentages (`CWE-20`). */
export type UiScale = 90 | 100 | 110;

/** Allowed desktop experience complexity tiers (`CWE-20`). */
export type UiDisplayMode = 'simple' | 'advanced';

/** Allowed hardware configuration preset identifiers (`CWE-20`). */
export type ProfilePresetName =
  | 'custom'
  | 'fast-8gb'
  | 'workstation-32gb'
  | 'swarm-coordinator';

/** Persistent loopback backend and Studio preferences configuration. */
export interface DesktopSettings {
  proxyUrl: string;
  runtimeUrl: string;
  ollamaUrl: string;
  modelsDir: string;
  dbPath: string;
  ramBudgetMb: number | null;
  tokenBudget: number;
  airlockThreshold: number;
  topKTools: number;
  mockOllama: boolean;
  mockTools: boolean;
  fsRoot: string | null;
  allowWriteTools: boolean;
  telemetryPollMs: number;
  theme: StudioTheme;
  accentColor: AccentColor;
  uiScale: UiScale;
  compactMode: boolean;
  uiMode: UiDisplayMode;
  layoutConfig: Record<string, unknown> | null;
  activePreset: ProfilePresetName;
  activeModelMode: ModelExecutionMode;
  activeQualityTier: QualityTier | 'custom';
  // nexus-proxy middleware tuning
  workingMemoryMaxWords: number;
  episodicRecallBudgetTokens: number;
  systemInstructionsOverride: string | null;
  semanticCacheEnabled: boolean;
  semanticCacheThreshold: number;
  readonlyCacheTtlMs: number;
  failureLoopGuard: boolean;
  strictSchemaValidation: boolean;
  requireFactProvenance: boolean;
  visionDedupEnabled: boolean;
  // nexus-runtime engine & kernel tuning
  computeBackend: 'auto' | 'cpu' | 'simd' | 'wgpu';
  kvCacheDtype: 'fp16' | 'q8_0' | 'q4_0' | 'zero_ssm';
  numThreads: number;
  contextTokens: number;
  batchSize: number;
  gpuOffloadPct: number;
  lookaheadHorizonK: number;
  defaultTemp: number;
  defaultTopK: number;
  defaultTopP: number;
  defaultMaxTokens: number;
  defaultRepetitionPenalty: number;
  speculativeDecoding: boolean;
  zeroSkippingEnabled: boolean;
  modelSizeBHint: number;
  // nexus-ollama compiler defaults
  defaultQuantPolicy: QuantPolicy;
  defaultGroupSize: 32 | 64 | 128 | 256;
  // Fourth Mode swarm & sweep defaults
  fourthModeSliceB: number;
  fourthModeConcurrencyM: number;
  fourthModeCoreTrunkB: number;
  fourthModeQuorumMode: string;
  fourthModeSweepPolicy: 'incremental_turns' | 'exhaustive_sweep';
  updatedAt: string | null;
}

/** Allow-listed local NEXUS daemon names eligible for process supervision (`CWE-78`). */
export type ManagedServiceName = 'nexus-proxy' | 'nexus-runtime';

/** Allow-listed lifecycle control actions (`CWE-20`). */
export type ServiceControlAction = 'start' | 'stop' | 'restart';

/** Request payload for `POST /api/desktop/services/control`. */
export interface ServiceControlRequest {
  service: ManagedServiceName;
  action: ServiceControlAction;
  mockOllama?: boolean;
}

/** Runtime status & bounded scrubbed log tail for a supervised local daemon. */
export interface ManagedServiceStatus {
  service: ManagedServiceName;
  managed: boolean;
  running: boolean;
  externalOnline?: boolean;
  restartRequired?: boolean;
  pid: number | null;
  binaryFound: boolean;
  binaryPath: string | null;
  mockOllama: boolean;
  startedAt: string | null;
  exitCode: number | null;
  lastError: string | null;
  logs: string[];
}

/** Response payload for `GET /api/desktop/services`. */
export interface ServicesStatusResponse {
  ok: boolean;
  timestamp: string;
  services: Record<ManagedServiceName, ManagedServiceStatus>;
}

/** Secret-scrubbed telemetry & diagnostic snapshot exported by `GET /api/desktop/diagnostics`. */
export interface DiagnosticsExportResponse {
  ok: boolean;
  generatedAt: string;
  service: 'nexus-desktop';
  version: string;
  bind: { host: string; port: number };
  settings: DesktopSettings;
  hardware: HardwareProfile;
  probes: {
    nexusProxy: ServiceProbeResult;
    nexusRuntime: ServiceProbeResult;
    ollama: ServiceProbeResult;
  };
  managedServices: Record<ManagedServiceName, ManagedServiceStatus>;
  localModelsCount: number;
  proxyStateDetails: Record<string, unknown> | null;
  runtimeSweeps: Record<string, unknown> | null;
}
