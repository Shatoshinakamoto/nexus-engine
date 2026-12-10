/**
 * File: claude-ui/src/lib/unxParity.ts
 * Purpose: Pure, strictly-typed desktop contract helpers implementing the Universal `.nxm` Desktop
 *          Parity Requirements (`DR-09`..`DR-12`, `DR-17`, `DR-20`, `DR-21`, `DR-23`..`DR-27`,
 *          `DR-32`, `DR-36`, `DR-38`..`DR-47`, `DR-49`). Each helper enforces the exact validation,
 *          consent, honesty, and fail-closed security rules pinned in `docs/roadmap/universal-nxm/07-nexus-parity-map.md`
 *          and `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md`.
 * Security:
 *  - Every user-controlled input is range- and format-checked before building a request (CWE-20).
 *  - Exposure outside loopback is off by default and requires an explicit warning + API key (NIST SC-7, CWE-1188).
 *  - Voice cloning and identifiable-people media production fail closed without explicit consent (EU AI Act Art. 50).
 *  - Unverified local productions are always marked "produced here, not verified" until a conformance run passes.
 *  - Inline chat media outputs accept digest-keyed allow-listed MIME handles only (never raw HTML, CWE-79).
 * Dependencies: none (pure TypeScript).
 */

/* ------------------------------------------------------------ Composites & Storage (DR-09, DR-10, DR-11, DR-12, DR-32, DR-49) */

export interface CompositePart {
  id: string;
  role: string;
  bound: boolean;
  sizeBytes: number;
  sharedByPipelines?: readonly string[];
}

export interface CompositeCapabilityRequirement {
  capability: string;
  requiredRoles: readonly string[];
}

/**
 * `DR-09`: Describes parts of a composite, their roles, what is bound, and what roles are
 * missing to unlock each requested capability.
 */
export function inspectCompositeParts(
  parts: readonly CompositePart[],
  requirements: readonly CompositeCapabilityRequirement[],
): {
  boundRoles: string[];
  unboundRoles: string[];
  missingForCapabilities: { capability: string; missingRoles: string[] }[];
} {
  const boundSet = new Set(parts.filter((p) => p.bound).map((p) => p.role));
  const boundRoles = [...boundSet];
  const unboundRoles = parts.filter((p) => !p.bound).map((p) => p.role);
  const missingForCapabilities = requirements
    .map((req) => ({
      capability: req.capability,
      missingRoles: req.requiredRoles.filter((r) => !boundSet.has(r)),
    }))
    .filter((m) => m.missingRoles.length > 0);
  return { boundRoles, unboundRoles, missingForCapabilities };
}

export interface CompositeHistoryEntry {
  revision: number;
  addedPartId: string;
  previousParts: readonly CompositePart[];
  unlockedCapabilities: readonly string[];
}

/**
 * `DR-10`: Computes the capability diff before adding a part to a composite and supports
 * rolling back to a previous revision from history.
 */
export function previewAddToComposite(
  current: readonly CompositePart[],
  addition: CompositePart,
  requirements: readonly CompositeCapabilityRequirement[],
): { unlockedCapabilities: string[]; nextParts: CompositePart[] } {
  const before = new Set(inspectCompositeParts(current, requirements).missingForCapabilities.map((m) => m.capability));
  const nextParts = [...current, addition];
  const after = new Set(inspectCompositeParts(nextParts, requirements).missingForCapabilities.map((m) => m.capability));
  const unlockedCapabilities = [...before].filter((cap) => !after.has(cap));
  return { unlockedCapabilities, nextParts };
}

/** `DR-10`: Restores the composite's parts from a recorded history revision. */
export function rollbackCompositeRevision(
  history: readonly CompositeHistoryEntry[],
  revision: number,
): CompositePart[] | null {
  const entry = history.find((h) => h.revision === revision);
  return entry ? [...entry.previousParts] : null;
}

/**
 * `DR-11`: Explains linked versus packed payload mode in plain words with the disk cost.
 */
export function formatPayloadModeCost(mode: "linked" | "packed", totalPartsBytes: number): {
  label: string;
  additionalDiskBytes: number;
  explanation: string;
} {
  const safeBytes = Math.max(0, Math.floor(totalPartsBytes));
  if (mode === "linked") {
    return {
      label: "Linked (zero copy)",
      additionalDiskBytes: 0,
      explanation: `Linked keeps weights in their original files (0 B extra disk cost; references ${safeBytes} B).`,
    };
  }
  return {
    label: "Packed (single file)",
    additionalDiskBytes: safeBytes,
    explanation: `Packed copies every component into one portable container (+${safeBytes} B on disk).`,
  };
}

/**
 * `DR-12`: Warns which pipelines lose a capability if a shared part is deleted.
 */
export function sharedPartDeletionWarning(part: CompositePart): {
  isShared: boolean;
  affectedPipelines: string[];
  warning: string | null;
} {
  const affectedPipelines = [...(part.sharedByPipelines ?? [])];
  if (affectedPipelines.length === 0) {
    return { isShared: false, affectedPipelines: [], warning: null };
  }
  return {
    isShared: true,
    affectedPipelines,
    warning: `Deleting '${part.id}' (${part.role}) removes a shared component used by: ${affectedPipelines.join(", ")}.`,
  };
}

export type PlainSizeTier = "small" | "balanced" | "large";

export interface PlainSizeOption {
  tier: PlainSizeTier;
  label: string;
  policy: "ternary-all" | "q4_0" | "q8_0";
  bitsPerWeight: number;
  summary: string;
}

/** `DR-32`: Plain-words size choices with exact technical numbers available on demand. */
export const PLAIN_SIZE_OPTIONS: readonly PlainSizeOption[] = [
  { tier: "small", label: "Small", policy: "ternary-all", bitsPerWeight: 1.6, summary: "Smallest footprint on disk and RAM (ternary-all, ~1.6 bpw)." },
  { tier: "balanced", label: "Balanced", policy: "q4_0", bitsPerWeight: 4.5, summary: "Balanced size and quality (q4_0, ~4.5 bpw)." },
  { tier: "large", label: "Large", policy: "q8_0", bitsPerWeight: 8.5, summary: "Highest local fidelity (q8_0, ~8.5 bpw)." },
];

/** `DR-32`: Estimates the resulting byte size for a plain-words size choice. */
export function estimatePlainSizeBytes(tier: PlainSizeTier, paramCount: number): { option: PlainSizeOption; estimatedBytes: number } {
  const option = PLAIN_SIZE_OPTIONS.find((o) => o.tier === tier) ?? PLAIN_SIZE_OPTIONS[1];
  const estimatedBytes = Math.max(0, Math.round((Math.max(0, paramCount) * option.bitsPerWeight) / 8));
  return { option, estimatedBytes };
}

export interface StorageStoreEntry {
  store: "models" | "outputs" | "datasets" | "caches";
  bytes: number;
  mode: "linked" | "packed";
  sharedPipelines?: readonly string[];
}

/**
 * `DR-49`: Summarizes disk usage per store (models, outputs, datasets, caches) in plain words,
 * showing linked vs packed and pipelines affected before any deletion.
 */
export function summarizeStorageStores(entries: readonly StorageStoreEntry[]): {
  totalBytes: number;
  byStore: Record<StorageStoreEntry["store"], number>;
  deleteWarnings: string[];
} {
  const byStore: Record<StorageStoreEntry["store"], number> = { models: 0, outputs: 0, datasets: 0, caches: 0 };
  let totalBytes = 0;
  const deleteWarnings: string[] = [];
  for (const e of entries) {
    const b = Math.max(0, e.bytes);
    byStore[e.store] += b;
    totalBytes += b;
    if (e.sharedPipelines && e.sharedPipelines.length > 0) {
      deleteWarnings.push(`${e.store} (${e.mode}) is shared by: ${e.sharedPipelines.join(", ")}`);
    }
  }
  return { totalBytes, byStore, deleteWarnings };
}

/* ------------------------------------------------------------ Local API Exposure (DR-17) */

export interface LocalApiExposureConfig {
  enabled: boolean;
  host: string;
  apiKeys: readonly string[];
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

/**
 * `DR-17`: Validates local API exposure settings (off by default, warns when leaving loopback,
 * requires at least one API key before binding outside loopback; NIST SC-7, CWE-1188).
 */
export function validateApiExposure(cfg: LocalApiExposureConfig): {
  ok: boolean;
  leavesLoopback: boolean;
  warning: string | null;
  error: string | null;
} {
  const host = cfg.host.trim().toLowerCase();
  const leavesLoopback = cfg.enabled && !LOOPBACK_HOSTS.has(host);
  if (!cfg.enabled) {
    return { ok: true, leavesLoopback: false, warning: null, error: null };
  }
  if (!host || /[\s/\\]/.test(host)) {
    return { ok: false, leavesLoopback: false, warning: null, error: "Host must be a valid bind address." };
  }
  if (leavesLoopback && cfg.apiKeys.filter((k) => k.trim().length >= 16).length === 0) {
    return {
      ok: false,
      leavesLoopback: true,
      warning: `Binding to '${cfg.host}' exposes the local API beyond this computer.`,
      error: "Add at least one API key (16+ characters) before exposing the API off loopback.",
    };
  }
  return {
    ok: true,
    leavesLoopback,
    warning: leavesLoopback ? `Warning: '${cfg.host}' is reachable from other computers on the network.` : null,
    error: null,
  };
}

/* ------------------------------------------------------------ Create, Inpaint, Gallery, Media & Workflows (DR-20..27, DR-36, DR-38..40) */

export interface ImageAdapterCandidate {
  id: string;
  baseArch: string;
  kind: "lora" | "controlnet" | "ip-adapter";
}

export interface ImageCreateParams {
  prompt: string;
  negativePrompt?: string;
  baseArch: string;
  width: number;
  height: number;
  steps: number;
  seed: number;
  sampler: string;
  adapterIds?: readonly string[];
}

/** `DR-20`: Filters adapters and control models to those compatible with the chosen base architecture. */
export function filterCompatibleImageAdapters(
  baseArch: string,
  candidates: readonly ImageAdapterCandidate[],
): ImageAdapterCandidate[] {
  return candidates.filter((c) => c.baseArch === baseArch);
}

/** `DR-20`: Validates image creation parameters before submitting to the runtime (CWE-20). */
export function validateImageCreateRequest(
  p: ImageCreateParams,
  candidates: readonly ImageAdapterCandidate[],
): { ok: true } | { ok: false; error: string } {
  if (!p.prompt.trim()) return { ok: false, error: "Prompt is required." };
  if (p.width < 64 || p.width > 2048 || p.height < 64 || p.height > 2048) {
    return { ok: false, error: "Image dimensions must be between 64 and 2048 px." };
  }
  if (p.steps < 1 || p.steps > 150) return { ok: false, error: "Steps must be between 1 and 150." };
  if (!Number.isInteger(p.seed) || p.seed < 0 || p.seed > 0xffffffff) {
    return { ok: false, error: "Seed must be a 32-bit unsigned integer." };
  }
  const compatibleIds = new Set(filterCompatibleImageAdapters(p.baseArch, candidates).map((c) => c.id));
  for (const id of p.adapterIds ?? []) {
    if (!compatibleIds.has(id)) {
      return { ok: false, error: `Adapter '${id}' is not compatible with base '${p.baseArch}'.` };
    }
  }
  return { ok: true };
}

export interface InpaintMaskSpec {
  mode: "inpaint" | "outpaint";
  canvasWidth: number;
  canvasHeight: number;
  brushRadiusPx: number;
  maskedPixelCount: number;
  outpaintPadPx?: { top: number; right: number; bottom: number; left: number };
}

/** `DR-21`: Validates mask brush geometry for inpainting and outpainting canvas operations. */
export function validateInpaintMaskSpec(spec: InpaintMaskSpec): { ok: true } | { ok: false; error: string } {
  if (spec.canvasWidth < 64 || spec.canvasWidth > 4096 || spec.canvasHeight < 64 || spec.canvasHeight > 4096) {
    return { ok: false, error: "Canvas dimensions must be between 64 and 4096 px." };
  }
  if (spec.brushRadiusPx < 1 || spec.brushRadiusPx > 512) {
    return { ok: false, error: "Brush radius must be between 1 and 512 px." };
  }
  if (spec.mode === "inpaint" && spec.maskedPixelCount <= 0) {
    return { ok: false, error: "Paint at least one mask stroke before inpainting." };
  }
  if (spec.mode === "outpaint") {
    const pad = spec.outpaintPadPx;
    const totalPad = pad ? pad.top + pad.right + pad.bottom + pad.left : 0;
    if (totalPad <= 0) return { ok: false, error: "Outpainting requires positive padding on at least one edge." };
  }
  return { ok: true };
}

export interface GalleryEntry {
  digest: string;
  createdAtMs: number;
  settings: ImageCreateParams;
  embeddedRecord: boolean;
}

/** `DR-23`: Reuses full settings from a gallery entry and plans export with or without embedded record. */
export function reuseGallerySettings(entry: GalleryEntry): ImageCreateParams {
  return { ...entry.settings, adapterIds: entry.settings.adapterIds ? [...entry.settings.adapterIds] : undefined };
}

/** `DR-23`: Plans exporting a gallery item with or without its embedded generation record. */
export function planGalleryExport(
  entry: GalleryEntry,
  includeEmbeddedRecord: boolean,
): { digest: string; includeEmbeddedRecord: boolean; note: string } {
  return {
    digest: entry.digest,
    includeEmbeddedRecord,
    note: includeEmbeddedRecord
      ? "Exports with the signed embedded generation record intact."
      : "Exports image pixels only (embedded record omitted on user request).",
  };
}

export interface InlineToolMedia {
  digest: string;
  mime: "image/png" | "image/webp" | "audio/wav" | "video/mp4";
  altText: string;
}

const ALLOWED_MEDIA_MIMES = new Set(["image/png", "image/webp", "audio/wav", "video/mp4"]);

/**
 * `DR-24`: Extracts safe, digest-keyed inline media items produced by a chat tool (no raw HTML, CWE-79).
 */
export function extractInlineMediaResults(rawItems: readonly Record<string, unknown>[]): InlineToolMedia[] {
  const out: InlineToolMedia[] = [];
  for (const item of rawItems) {
    const digest = typeof item.digest === "string" ? item.digest.trim() : "";
    const mime = typeof item.mime === "string" ? item.mime.trim() : "";
    const altText = typeof item.altText === "string" ? item.altText.slice(0, 240) : "Generated media";
    if (/^[a-f0-9]{16,64}$/i.test(digest) && ALLOWED_MEDIA_MIMES.has(mime)) {
      out.push({ digest, mime: mime as InlineToolMedia["mime"], altText });
    }
  }
  return out;
}

export interface MediaSafeguardToggle {
  id: "watermark" | "provenance_record" | "prompt_filter";
  enabled: boolean;
  plainExplanation: string;
}

/** `DR-25`: Plain-language explanations for generated media safeguard toggles. */
export const DEFAULT_MEDIA_SAFEGUARDS: readonly MediaSafeguardToggle[] = [
  { id: "watermark", enabled: true, plainExplanation: "Marks generated images and audio as AI-generated." },
  { id: "provenance_record", enabled: true, plainExplanation: "Saves the prompt, model digest, and seed alongside outputs." },
  { id: "prompt_filter", enabled: true, plainExplanation: "Blocks prohibited generation requests before running." },
];

/**
 * `DR-25`: Voice cloning consent step that cannot be skipped (fail-closed).
 */
export function requireVoiceCloningConsent(consent: {
  speakerNamed: string;
  explicitConsentConfirmed: boolean;
  recordedAtMs?: number;
}): { ok: true; record: string } | { ok: false; error: string } {
  if (!consent.explicitConsentConfirmed || !consent.speakerNamed.trim()) {
    return { ok: false, error: "Voice cloning cannot proceed without explicit recorded speaker consent." };
  }
  return {
    ok: true,
    record: `Consent confirmed for '${consent.speakerNamed.trim()}' at ${consent.recordedAtMs ?? Date.now()}`,
  };
}

export interface VideoAudioJobRequest {
  kind: "video" | "audio";
  prompt: string;
  durationSeconds: number;
  fps?: number;
  postProcess?: readonly ("upscale" | "frame-interpolation")[];
}

/**
 * `DR-26`: Validates video and audio generation bounds (`UNX-RUN-10`: duration 0.5..=30.0 s,
 * fps 1.0..=30.0) and reports planned post-processing status honestly.
 */
export function validateVideoAudioJobRequest(req: VideoAudioJobRequest): {
  ok: boolean;
  error?: string;
  postProcessNotes: string[];
} {
  if (!req.prompt.trim()) return { ok: false, error: "Prompt is required.", postProcessNotes: [] };
  if (req.durationSeconds < 0.5 || req.durationSeconds > 30.0) {
    return { ok: false, error: "Duration must be between 0.5 and 30.0 seconds.", postProcessNotes: [] };
  }
  if (req.kind === "video" && req.fps !== undefined && (req.fps < 1.0 || req.fps > 30.0)) {
    return { ok: false, error: "Frame rate must be between 1.0 and 30.0 fps.", postProcessNotes: [] };
  }
  const postProcessNotes = (req.postProcess ?? []).map((step) =>
    step === "frame-interpolation" ? "frame-interpolation: Planned" : "upscale: compatible G4 post-process",
  );
  return { ok: true, postProcessNotes };
}

export interface PipelineStageRow {
  stage: string;
  componentId: string;
  role: string;
  promptHelpReason?: string;
}

/** `DR-27`: Builds a simple read-only pipeline graph (nodes per component, edges per stage step). */
export function buildReadOnlyPipelineGraph(rows: readonly PipelineStageRow[]): {
  nodes: { id: string; label: string; role: string }[];
  edges: { from: string; to: string; stage: string }[];
  promptHelpNotes: string[];
} {
  const nodes = rows.map((r) => ({ id: r.componentId, label: `${r.stage}: ${r.componentId}`, role: r.role }));
  const edges: { from: string; to: string; stage: string }[] = [];
  for (let i = 1; i < rows.length; i++) {
    edges.push({ from: rows[i - 1].componentId, to: rows[i].componentId, stage: rows[i].stage });
  }
  const promptHelpNotes = rows
    .filter((r) => Boolean(r.promptHelpReason))
    .map((r) => `${r.stage}: ${r.promptHelpReason}`);
  return { nodes, edges, promptHelpNotes };
}

/** `DR-36`: Builds a bounded text-to-image search request (CWE-20). */
export function buildImageSearchRequest(
  query: string,
  topK = 12,
): { ok: true; body: { query: string; top_k: number } } | { ok: false; error: string } {
  const q = query.trim();
  if (!q || q.length > 512) return { ok: false, error: "Search query must be 1 to 512 characters." };
  const k = Math.min(100, Math.max(1, Math.floor(topK)));
  return { ok: true, body: { query: q, top_k: k } };
}

/**
 * `DR-38`: Checks whether the selected chat model can hear attached audio or watch attached video
 * and returns a clear indicator when it cannot.
 */
export function checkMediaAttachmentSupport(
  attachmentKind: "audio" | "video",
  modelCapabilities: readonly string[],
): { supported: boolean; indicator: string } {
  const caps = new Set(modelCapabilities.map((c) => c.toLowerCase()));
  if (attachmentKind === "audio") {
    const supported = caps.has("audio-input") || caps.has("speech-to-text") || caps.has("audio");
    return {
      supported,
      indicator: supported ? "Selected model can hear attached audio." : "Selected model cannot hear audio attachments.",
    };
  }
  const supported = caps.has("video-input") || caps.has("video");
  return {
    supported,
    indicator: supported ? "Selected model can watch attached video." : "Selected model cannot watch video attachments.",
  };
}

/** `DR-39`: Builds a bounded image edit or batch/grid sweep plan with prompt-improve / describe actions. */
export function buildSweepGridPlan(input: {
  basePrompt: string;
  seeds: readonly number[];
  stepsList: readonly number[];
  editInstruction?: string;
}): { ok: true; totalCells: number; cells: { seed: number; steps: number; prompt: string }[] } | { ok: false; error: string } {
  if (!input.basePrompt.trim()) return { ok: false, error: "Base prompt is required." };
  const totalCells = input.seeds.length * input.stepsList.length;
  if (totalCells === 0 || totalCells > 64) {
    return { ok: false, error: "Sweep grid must contain between 1 and 64 cells." };
  }
  const prompt = input.editInstruction?.trim()
    ? `${input.basePrompt.trim()} (${input.editInstruction.trim()})`
    : input.basePrompt.trim();
  const cells: { seed: number; steps: number; prompt: string }[] = [];
  for (const seed of input.seeds) {
    for (const steps of input.stepsList) {
      cells.push({ seed, steps, prompt });
    }
  }
  return { ok: true, totalCells, cells };
}

const SUPPORTED_IMPORT_STAGES = new Set(["prompt-encode", "sample", "decode", "upscale", "tool-call"]);

/**
 * `DR-40`: Produces a workflow import compatibility report naming every step that cannot be mapped.
 */
export function buildWorkflowImportCompatibilityReport(
  steps: readonly { id: string; stageType: string }[],
): { compatible: boolean; mappedIds: string[]; unmappedSteps: { id: string; stageType: string; reason: string }[] } {
  const mappedIds: string[] = [];
  const unmappedSteps: { id: string; stageType: string; reason: string }[] = [];
  for (const s of steps) {
    if (SUPPORTED_IMPORT_STAGES.has(s.stageType)) {
      mappedIds.push(s.id);
    } else {
      unmappedSteps.push({
        id: s.id,
        stageType: s.stageType,
        reason: `Stage '${s.stageType}' has no mapped local runner in this version.`,
      });
    }
  }
  return { compatible: unmappedSteps.length === 0, mappedIds, unmappedSteps };
}

/* ------------------------------------------------------------ Production Surfaces (DR-41..DR-47) */

export interface FineTuneEstimateInput {
  baseModelParamsB: number;
  datasetRows: number;
  method: "adapter" | "full";
  preset: "quick" | "balanced" | "thorough";
}

/**
 * `DR-41`: Estimates time, memory, disk, and tool before starting a fine-tune job.
 */
export function estimateFineTuneJob(input: FineTuneEstimateInput): {
  tool: string;
  estimatedMinutes: number;
  estimatedRamGb: number;
  estimatedDiskGb: number;
} {
  const mult = input.preset === "quick" ? 1 : input.preset === "balanced" ? 2 : 4;
  const methodFactor = input.method === "adapter" ? 0.35 : 1.8;
  const params = Math.max(0.1, input.baseModelParamsB);
  const rows = Math.max(1, input.datasetRows);
  return {
    tool: input.method === "adapter" ? "nexus-runtime lora-train" : "nexus-runtime full-finetune",
    estimatedMinutes: Math.max(1, Math.round((params * rows * mult * methodFactor) / 500)),
    estimatedRamGb: Math.max(2, Math.round(params * (input.method === "adapter" ? 1.5 : 4.5))),
    estimatedDiskGb: Math.max(1, Math.round(params * (input.method === "adapter" ? 0.4 : 2.2))),
  };
}

export interface DatasetLibraryEntry {
  id: string;
  licence: string;
  sizeBytes: number;
  rowCount: number;
  consentState: "confirmed" | "pending" | "revoked";
  productionRunIds: readonly string[];
  kind: "sft" | "preference";
}

/** `DR-42`: Validates a preference dataset pair (`chosen` and `rejected`) and summarizes dataset metadata. */
export function validatePreferencePair(pair: { prompt: string; chosen: string; rejected: string }): boolean {
  return Boolean(pair.prompt.trim() && pair.chosen.trim() && pair.rejected.trim() && pair.chosen !== pair.rejected);
}

/**
 * `DR-43`: Enforces consent before speech-synthesis or identifiable-people image/video jobs, checks
 * recording quality, and lists outputs quarantined if consent is revoked.
 */
export function checkProductionConsent(input: {
  jobKind: "speech-synthesis" | "image" | "video" | "text";
  containsIdentifiablePeople: boolean;
  consentConfirmed: boolean;
  recordingQualitySnrDb?: number;
}): { ok: boolean; error?: string; qualityWarning?: string } {
  const needsConsent = input.jobKind === "speech-synthesis" || ((input.jobKind === "image" || input.jobKind === "video") && input.containsIdentifiablePeople);
  if (needsConsent && !input.consentConfirmed) {
    return { ok: false, error: "Explicit consent is required before running this production job." };
  }
  const qualityWarning =
    input.recordingQualitySnrDb !== undefined && input.recordingQualitySnrDb < 15
      ? `Recording SNR (${input.recordingQualitySnrDb} dB) is noisy; re-record in a quieter room.`
      : undefined;
  return { ok: true, qualityWarning };
}

/** `DR-43`: Returns outputs quarantined when consent for a subject/dataset is revoked. */
export function consentRevocationQuarantine(
  outputs: readonly { id: string; consentSubjectId: string }[],
  revokedSubjectId: string,
): string[] {
  return outputs.filter((o) => o.consentSubjectId === revokedSubjectId).map((o) => o.id);
}

/**
 * `DR-44`: Previews the combined licence result of a merge before it runs (most-restrictive union).
 */
export function previewMergeLicence(parents: readonly { id: string; licence: string; weight: number }[]): {
  ok: boolean;
  resultingLicence: string;
  error?: string;
} {
  if (parents.length < 2) return { ok: false, resultingLicence: "unknown", error: "Choose at least two parent models." };
  const licences = [...new Set(parents.map((p) => p.licence.trim() || "unknown"))];
  const resultingLicence = licences.includes("unknown") ? "unknown (review required)" : licences.join(" AND ");
  return { ok: true, resultingLicence };
}

/** `DR-45`: Extends `DR-32` size choice with calibration dataset selection and fidelity report binding. */
export function buildCalibratedQuantRequest(input: {
  tier: PlainSizeTier;
  calibrateOnMyData: boolean;
  calibrationDatasetId?: string;
}): { ok: true; policy: PlainSizeOption["policy"]; calibrationDatasetId: string | null } | { ok: false; error: string } {
  const option = PLAIN_SIZE_OPTIONS.find((o) => o.tier === input.tier) ?? PLAIN_SIZE_OPTIONS[1];
  if (input.calibrateOnMyData && !input.calibrationDatasetId?.trim()) {
    return { ok: false, error: "Select a calibration dataset before enabling 'calibrate on my data'." };
  }
  return {
    ok: true,
    policy: option.policy,
    calibrationDatasetId: input.calibrateOnMyData ? input.calibrationDatasetId!.trim() : null,
  };
}

export interface ProductionRecordView {
  id: string;
  baseModel: string;
  datasetId: string;
  recipe: string;
  tool: string;
  consentRecorded: boolean;
  conformancePassed: boolean;
  baseEvalDelta?: number;
}

/**
 * `DR-46`: Formats a produced model's provenance status — always marked
 * `"produced here, not verified"` until a conformance run passes.
 */
export function formatProductionRecordStatus(rec: ProductionRecordView): {
  badge: "Verified conformance" | "produced here, not verified";
  summary: string;
} {
  const badge = rec.conformancePassed ? "Verified conformance" : "produced here, not verified";
  const delta = rec.baseEvalDelta !== undefined ? ` (vs base: ${rec.baseEvalDelta >= 0 ? "+" : ""}${rec.baseEvalDelta.toFixed(2)})` : "";
  return {
    badge,
    summary: `${rec.baseModel} + ${rec.datasetId} via ${rec.tool} [${rec.recipe}]${delta}`,
  };
}

export interface ProductionActivityJob {
  id: string;
  state: "running" | "paused" | "stopped" | "done";
  progressPct: number;
  diskBytes: number;
  memoryBytes: number;
  gpuUtilPct: number;
  tempC: number;
  samplePreview?: string;
}

/**
 * `DR-47`: Formats a production job for the Activity view with progress, resource use,
 * sample preview availability, and stop/resume actions.
 */
export function formatProductionActivityJob(job: ProductionActivityJob): {
  canStop: boolean;
  canResume: boolean;
  resourceLine: string;
  hasPreview: boolean;
} {
  return {
    canStop: job.state === "running",
    canResume: job.state === "paused" || job.state === "stopped",
    resourceLine: `${Math.round(job.progressPct)}% · GPU ${Math.round(job.gpuUtilPct)}% · ${Math.round(job.tempC)}°C`,
    hasPreview: Boolean(job.samplePreview?.trim()),
  };
}
