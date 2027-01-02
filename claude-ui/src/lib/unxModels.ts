/**
 * File: claude-ui/src/lib/unxModels.ts
 * Purpose: Pure helpers for Universal Multi-Modal `.nxm` model cards (`DR-01..DR-08`,
 *          `DR-28`), Convert / Fuse / Compose `.nxm` v2.1 bundles (`UNX-P2`, `DR-22`, `DR-33`), and
 *          Model Production Provenance & Inherited License checks (`UNX-P9`).
 * Security & Honesty:
 *   - `UNX-SR-09` / `DR-03`: User-entered labels always carry `trust === "user_label"`
 *     and display `"You said"` — never `"Verified"`.
 *   - `UNX-ETH-02`: Speech/voice fine-tuning or cloning requires an explicit
 *     `consent-<id>` record before submission.
 *   - `shellQuote` refuses ASCII control characters (`CWE-78`).
 */
import type { LocalModel, ModelFormat } from "../bridge/types";

export type FuseAlgorithm = "linear" | "slerp" | "ties" | "dare";

export const FUSE_ALGORITHMS: { value: FuseAlgorithm; label: string; minModels: number; maxModels: number }[] = [
  { value: "linear", label: "Linear (weighted average)", minModels: 2, maxModels: 8 },
  { value: "slerp", label: "SLERP (two models)", minModels: 2, maxModels: 2 },
  { value: "ties", label: "TIES (trim, elect sign, merge)", minModels: 2, maxModels: 8 },
  { value: "dare", label: "DARE (drop and rescale)", minModels: 2, maxModels: 8 },
];

/** Formats each source format can be converted into, with the toolchain status. */
export function conversionTargets(from: ModelFormat): { target: ModelFormat; status: "available" | "planned"; note: string }[] {
  switch (from) {
    case "safetensors":
      return [
        { target: "nexus-ternary", status: "available", note: "SVD + 1.58-bit ternary weight compiler" },
        { target: "nxm", status: "available", note: "Compose into a .nxm v2.1 bundle" },
        { target: "gguf", status: "planned", note: "Quantised GGUF export" },
      ];
    case "gguf":
      return [
        { target: "nxm", status: "available", note: "Wrap as a linked or packed payload in .nxm v2.1" },
        { target: "safetensors", status: "planned", note: "Dequantise to SafeTensors" },
      ];
    case "pytorch":
    case "numpy":
    case "onnx":
      return [{ target: "safetensors", status: "planned", note: "Safe tensor re-serialisation" }];
    default:
      return [];
  }
}

export function sourceHint(m: Pick<LocalModel, "format" | "name">): string {
  const t = conversionTargets(m.format);
  return t.length ? `${m.name}: ${t.length} conversion path(s)` : `${m.name}: nothing to convert from ${m.format}`;
}

/** Single-quotes a path for a POSIX shell, refusing control characters (`CWE-78`). */
export function shellQuote(s: string): string {
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f]/.test(s)) throw new Error("Path contains control characters.");
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

export interface ConvertJob {
  input: string;
  outputDir: string;
  target: ModelFormat;
  calibrate: boolean;
  profileSparsity: boolean;
}

export function convertCommand(j: ConvertJob): { status: "available" | "planned"; command: string } {
  if (j.target === "nexus-ternary") {
    const flags = [j.calibrate ? "--calibrate" : "", j.profileSparsity ? "--profile-sparsity" : ""].filter(Boolean).join(" ");
    return {
      status: "available",
      command: `python3 research/weight-compiler/compile_weights.py --input ${shellQuote(j.input)} --output ${shellQuote(j.outputDir)}${flags ? " " + flags : ""}`,
    };
  }
  if (j.target === "nxm") {
    return {
      status: "available",
      command: `nexus-ollama compile --input ${shellQuote(j.input)} --output ${shellQuote(j.outputDir)}/bundle.nxm --format nxm-v2`,
    };
  }
  return { status: "planned", command: `# planned: convert ${j.input} -> ${j.target} (runtime endpoint not shipped yet)` };
}

export interface FuseInput {
  model: string;
  weight: number;
}

/** Returns an error message, or null when the fuse request is valid. Weights must sum to ~1. */
export function validateFuse(algo: FuseAlgorithm, inputs: FuseInput[]): string | null {
  const spec = FUSE_ALGORITHMS.find((a) => a.value === algo)!;
  if (inputs.length < spec.minModels) return `${spec.label} needs at least ${spec.minModels} models.`;
  if (inputs.length > spec.maxModels) return `${spec.label} accepts at most ${spec.maxModels} models.`;
  if (new Set(inputs.map((i) => i.model)).size !== inputs.length) return "Each model can be used once.";
  if (inputs.some((i) => !(i.weight >= 0 && i.weight <= 1))) return "Weights must be between 0 and 1.";
  const sum = inputs.reduce((a, i) => a + i.weight, 0);
  if (Math.abs(sum - 1) > 0.01) return `Weights must add up to 1 (now ${sum.toFixed(2)}).`;
  return null;
}

export function normalizeWeights(inputs: FuseInput[]): FuseInput[] {
  const sum = inputs.reduce((a, i) => a + Math.max(0, i.weight), 0);
  if (sum <= 0) return inputs.map((i) => ({ ...i, weight: 1 / inputs.length }));
  return inputs.map((i) => ({ ...i, weight: Math.max(0, i.weight) / sum }));
}

/** Quantisation policies `POST /v1/nexus/jobs/convert` accepts (nexus-ollama `QuantPolicy`). */
export const CONVERT_POLICIES = ["q8_0", "q4_0", "f16", "ternary-hybrid", "ternary-all"] as const;
export type ConvertPolicy = (typeof CONVERT_POLICIES)[number];

/**
 * UIX-20: the runtime's quality limit of each quantisation: how alike the weights must stay (1 is the same). A test
 * holds it to registry/unx-fidelity-thresholds.json. `null`: there is no limit. The numbers are first estimates.
 */
export const QUALITY_LIMITS: Record<ConvertPolicy, number | null> = { q8_0: 0.999, q4_0: 0.98, f16: null, "ternary-hybrid": 0.98, "ternary-all": 0.97 };

/** What the runtime's quality check said when it held a conversion. */
export interface HeldConversion {
  measured: number | null;
  limit: number;
}

/** Reads the refusal of the quality check (fidelity_gate.rs `evaluate`); any other error gives null. */
export function heldConversion(error: unknown): HeldConversion | null {
  if (typeof error !== "string" || !error.includes("accept_low_fidelity=true")) return null;
  const limit = /(?:below|against) the (\d\.\d{1,6}) threshold/.exec(error);
  const measured = /cosine similarity of (-?\d\.\d{1,6})/.exec(error);
  return limit ? { limit: Number(limit[1]), measured: measured ? Number(measured[1]) : null } : null;
}

/** Output name rule shared with the runtime (`validate_model_name`): 1-64 of letters, digits, . _ -. */
const OUT_NAME = /^[A-Za-z0-9._-]{1,64}$/;

/**
 * Output container of a conversion: `.nexus` v1 (native runtime), `.nxm` v2 bundle, `.dbrt` database runtime, or an
 * NXDB model folder (`.nxdbm`, NXDB-51: a GGUF imported with its tensor bytes unchanged, read by key at load).
 */
export type ConvertContainer = "nexus-v1" | "nxm-v2" | "dbrt" | "nxdb";

/**
 * True for NEXUS's own containers, which the runtime repacks (tensors unchanged) instead of converting. An NXDB model
 * folder (NXDB-51) is written out the same way: tensors the engine runs as stored are copied unchanged.
 */
export function isNexusContainerFormat(format: string): boolean {
  return format === "nexus-ternary" || format === "nxm" || format === "dbrt" || format === "nxdb";
}

/**
 * Builds the body of the real `modelsConvert` job (mock audit MA-08: the Workshop used to send the invalid
 * `policy: "nxm-v2"` and `format: "nexus-ternary"`, which the runtime refused).
 * @param source the model path (absolute, as the scan lists it, or relative to the runtime models folder).
 * @param outputName the output's base name; ".nexus" or ".nxm" is added. @param policy one of CONVERT_POLICIES.
 * @param container "nexus-v1" (runs in the native runtime; 2026-11-30), "nxm-v2" (one model with checksums, not signed; default) or "dbrt"
 *   (database-runtime container, 2026-12-07) or "nxdb" (NXDB model folder from a GGUF, NXDB-51). A NEXUS container or
 *   NXDB model folder source is repacked into the chosen container.
 * @param quality UIX-20: `min` a stricter quality limit (0..1), `keepAnyway` keeps a result below the limit.
 * @returns the request body; throws on a name or policy outside the allow-lists.
 * Security: allow-listed policy and name (CWE-20); the runtime re-validates the source path (CWE-22).
 */
export function convertRequest(
  source: string,
  outputName: string,
  policy: ConvertPolicy,
  container: ConvertContainer = "nxm-v2",
  quality: { min?: number; keepAnyway?: boolean } = {},
): Record<string, unknown> {
  const { min, keepAnyway } = quality;
  if (min !== undefined && !(min >= 0 && min <= 1)) throw new Error("The quality limit is a number from 0 to 1.");
  // UIX-20: both go to the runtime's quality check (UNX-QA-12); its record says that a result was kept below the limit.
  const gate = { ...(min !== undefined ? { min_mean_cosine_similarity: min } : {}), ...(keepAnyway ? { accept_low_fidelity: true } : {}) };
  const base = outputName.replace(/\.(nxm|nexus|dbrt|nxdbm)$/i, "");
  if (!OUT_NAME.test(base)) throw new Error("Output name must be 1-64 letters, digits, . _ or -.");
  if (!CONVERT_POLICIES.includes(policy)) throw new Error("Unknown quantisation policy.");
  // SECURITY: the container is one of four fixed values, never the caller's text (CWE-20).
  if (container === "nexus-v1") return { source, output_name: `${base}.nexus`, policy, format: "nexus-v1", verify_digest: true, ...gate };
  // `.dbrt` (DBRT-NX-1): compiled like `.nexus` with the same policy and fidelity gate, then packed by the runtime.
  if (container === "dbrt") return { source, output_name: `${base}.dbrt`, policy, format: "dbrt", verify_digest: true, ...gate };
  // NXDB-51: a GGUF source becomes an NXDB model folder (bytes unchanged, every partition hashed); the runtime refuses
  // any other source kind for this output. The policy is sent for the allow-list but does not change the bytes.
  if (container === "nxdb") return { source, output_name: `${base}.nxdbm`, policy, format: "nxdb", verify_digest: true, ...gate };
  return { source, output_name: `${base}.nxm`, policy, format: "nxm-v2", verify_digest: true, ...gate };
}

/**
 * Builds the body of the real `modelsFuse` job (`POST /v1/nexus/jobs/fuse`, mock audit MA-05). The old Workshop
 * only printed a "planned" spec.
 * @param licenses SPDX id per input (same order); an empty entry becomes NOASSERTION (UNX-LEG-01).
 * @param base the base model for TIES / DARE, else ignored.
 * Security: validated with validateFuse and the output-name allow-list before sending (CWE-20); the runtime
 * re-validates every path, digests every input and sizes the job caps itself.
 */
export function fuseRequest(algo: FuseAlgorithm, inputs: FuseInput[], output: string, licenses: string[], base?: string): Record<string, unknown> {
  const problem = validateFuse(algo, inputs);
  if (problem) throw new Error(problem);
  if (!OUT_NAME.test(output)) throw new Error("Output name must be 1-64 letters, digits, . _ or -.");
  const needsBase = algo === "ties" || algo === "dare";
  if (needsBase && !base) throw new Error(`${algo.toUpperCase()} needs a base model.`);
  const spdx = (s: string | undefined) => (s && /^[A-Za-z0-9.+-]{1,64}$/.test(s.trim()) ? s.trim() : "NOASSERTION");
  // The weights are re-normalised so rounding in the sliders never trips the runtime's sum-to-1 check.
  const weights = normalizeWeights(inputs).map((i) => i.weight);
  const body: Record<string, unknown> = {
    method: algo,
    models: inputs.map((i) => i.model),
    weights,
    output_name: output,
    parent_licenses: [...inputs.map((_, k) => spdx(licenses[k])), ...(needsBase ? [spdx(licenses[inputs.length])] : [])],
  };
  if (needsBase) body.base = base;
  return body;
}

/** True when a runtime job record's state is final (nexus-runtime `JobState::is_terminal`). */
export function jobIsTerminal(state: unknown): boolean {
  return state === "completed" || state === "failed" || state === "cancelled";
}

export interface ComposeSpec {
  name: string;
  mode: "linked" | "packed";
  payloads: string[];
}

export function validateCompose(c: ComposeSpec): string | null {
  if (!/^[\w.-]{1,64}$/.test(c.name)) return "Name must be 1-64 letters, digits, . _ or -.";
  if (c.payloads.length === 0) return "Add at least one payload.";
  return null;
}

export function composeSpec(c: ComposeSpec): string {
  return JSON.stringify({ job: "compose", profile: "2.1-composite", container: `${c.name}.nxm`, mode: c.mode, payloads: c.payloads }, null, 2);
}

// =============================================================================
// Phase 11 (`DR-01..DR-08`) Universal Model Card & Fit Helpers
// =============================================================================

export type TaskGroupFilter = "all" | "chat" | "vision" | "media" | "speech" | "embeddings";

/** `DR-01`: Plain-English model kind label. */
export function formatKindBadge(primaryKind?: string | null): string {
  switch ((primaryKind ?? "").toLowerCase()) {
    case "llm":
      return "Language model";
    case "vlm":
      return "Vision-language";
    case "image-gen":
      return "Image generator";
    case "video-gen":
      return "Video generator";
    case "asr":
      return "Speech-to-text";
    case "tts":
      return "Text-to-speech";
    case "embedding":
      return "Embeddings";
    case "reranker":
      return "Reranker";
    case "adapter":
      return "Adapter / LoRA";
    default:
      return "Model file";
  }
}

/** `DR-02`: Plain-English capability chip label. */
export function formatCapabilityChip(capId: string): string {
  const map: Record<string, string> = {
    "text-generation": "Text",
    chat: "Chat",
    "tool-use": "Tools",
    "structured-output": "JSON",
    reasoning: "Reasoning",
    code: "Code",
    "fill-in-middle": "Code completion",
    "vision-qa": "Vision",
    "image-generation": "Images",
    "image-editing": "Image edit",
    "video-generation": "Video",
    "speech-to-text": "Transcribe",
    "text-to-speech": "Speak",
    "voice-cloning": "Voice clone",
    embeddings: "Embeddings",
    reranking: "Rerank",
  };
  return map[capId] ?? capId;
}

/** `DR-03` / `UNX-SR-09`: Honest provenance badge — user labels ALWAYS show `"You said"` and never `"Verified"`. */
export function formatSourceTrustBadge(trust?: string | null, hasUserOverride = false): {
  label: string;
  tone: "ok" | "info" | "warn" | "neutral";
} {
  if (hasUserOverride || trust === "user_label") {
    return { label: "You said", tone: "info" };
  }
  switch ((trust ?? "").toLowerCase()) {
    case "verified":
      return { label: "Verified from weights", tone: "ok" };
    case "derived":
      return { label: "Derived from headers", tone: "info" };
    case "sidecar":
      return { label: "From config sidecar", tone: "neutral" };
    case "guessed":
      return { label: "Guessed from filename", tone: "warn" };
    default:
      return { label: "Unverified", tone: "neutral" };
  }
}

/** `DR-04`: Safety class badge (`S1` safe data, `S2` bounded graph, `S3` unsafe executable/pickle). */
export function formatSafetyBadge(safetyClass?: string | null): {
  label: string;
  tone: "ok" | "warn" | "danger" | "neutral";
} {
  switch ((safetyClass ?? "").toUpperCase()) {
    case "S1":
      return { label: "Safe data-only (S1)", tone: "ok" };
    case "S2":
      return { label: "Bounded graph (S2)", tone: "warn" };
    case "S3":
      return { label: "Unsafe pickle/code (S3)", tone: "danger" };
    default:
      return { label: "Unknown safety", tone: "neutral" };
  }
}

/** `DR-06`: Maps `FitEstimate.level` to UI badge tone. */
export function fitBadgeTone(level?: string | null): "ok" | "info" | "warn" | "danger" | "neutral" {
  switch (level) {
    case "fits_comfortably":
      return "ok";
    case "fits_tight":
      return "info";
    case "hybrid_offload":
      return "warn";
    case "wont_fit":
      return "danger";
    // The runtime's real `FitVerdict` values (nexus-detect lineage_and_fit.rs).
    case "fits_in_memory":
      return "ok";
    case "needs_offload":
      return "warn";
    case "too_large":
      return "danger";
    // "unknown": the runtime could not judge the file, so the badge says neither good nor bad.
    default:
      return "neutral";
  }
}

/** `DR-08`: Infers which task filter bucket a local file or tag belongs to. */
export function matchesTaskGroup(name: string, format: string, group: TaskGroupFilter): boolean {
  if (group === "all") return true;
  const low = `${name} ${format}`.toLowerCase();
  const isEmbed = low.includes("embed") || low.includes("bge") || low.includes("nomic") || low.includes("rerank");
  const isSpeech = low.includes("whisper") || low.includes("piper") || low.includes("kokoro") || low.includes("tts") || low.includes("asr");
  const isMedia = low.includes("sdxl") || low.includes("flux") || low.includes("diffusion") || low.includes("wan") || low.includes("unet");
  const isVision = low.includes("vl") || low.includes("llava") || low.includes("mmproj") || low.includes("vision") || low.includes("clip");

  switch (group) {
    case "embeddings":
      return isEmbed;
    case "speech":
      return isSpeech;
    case "media":
      return isMedia;
    case "vision":
      return isVision;
    case "chat":
      return !isEmbed && !isSpeech && !isMedia;
  }
}

/** `UNX-P9` / `UNX-ETH-02`: Validates a provenance draft before calling `productionRecordCreate`. */
export function validateProductionDraft(opts: {
  modality: string;
  jobKind: string;
  consentId: string;
  parentSha: string;
}): string | null {
  if (!/^[0-9a-f]{64}$/.test(opts.parentSha.trim())) {
    return "Parent SHA-256 must be 64 lowercase hex characters.";
  }
  if (opts.modality === "speech" && ["train", "fine-tune", "adapter"].includes(opts.jobKind)) {
    if (!/^consent-[a-z0-9_-]{8,64}$/.test(opts.consentId.trim())) {
      return "Speech/voice training requires a speaker consent ID matching consent-<8..64 chars>.";
    }
  }
  return null;
}

// =============================================================================
// Model Card adapter (mock audit 2026-11-29, MA-17)
// =============================================================================

/**
 * One line of "Why this tag" (UNX-DET-09, desktop half): the rule that fired, the header key or tensor name it read,
 * and what it saw. Built from the Tag Record's `evidence` entries; every field is display text only.
 */
export interface TagWhy {
  rule?: string;
  key?: string;
  saw: string;
}

/**
 * Maps a Tag Record `evidence` array to "Why this tag" lines (UNX-DET-09).
 * Security: only string fields are kept and each is cut to 256 characters (the record's own display bound), so a
 * crafted header cannot grow the card or inject markup - the view renders them as text (CWE-20, CWE-79, CWE-400).
 * At most 16 lines are kept per tag.
 */
export function adaptEvidence(raw: unknown): TagWhy[] {
  const cut = (v: unknown): string | undefined => (typeof v === "string" ? v.slice(0, 256) : undefined);
  return asArr(raw)
    .map(asObj)
    .filter((e): e is Obj => Boolean(e && typeof e.saw === "string"))
    .slice(0, 16)
    .map((e) => ({ rule: cut(e.rule), key: cut(e.key), saw: cut(e.saw) ?? "" }));
}

/** What the Model Card shows. Built from the runtime's real `GET /nexus/models/explain` answer by `adaptExplained`. */
export interface ModelCardData {
  record?: {
    primary_kind?: string;
    format?: { primary?: string; trust?: string; safety_class?: string };
    capabilities?: { id: string; status?: string; confidence?: string; why?: TagWhy[] }[];
    features?: { id: string; status?: string; confidence?: string; why?: TagWhy[] }[];
    safety?: { class?: string; flags?: string[] };
    unknowns?: string[];
    license?: string;
  };
  store?: { kind?: string; badge?: string; member_count?: number };
  fit?: { level?: string; badge?: string; headline?: string; estimated_total_bytes?: number; context_len_used?: number; warnings?: string[] };
  refusal?: { code?: string; headline?: string; detail?: string; remediation?: string } | null;
  local_support?: { status?: string; badge?: string; detail?: string };
  ollama_capabilities?: string[];
  user_label?: { display_name?: string; notes?: string; trust?: string } | null;
  /** What the header of a whisper.cpp, NumPy or TensorFlow Lite file says (UNX-FMT-10). */
  header?: { headline: string; facts: { label: string; value: string }[] };
  /** For one part of a model: what it can be used for and what is still missing (UNX-TAX-11). */
  part_needs?: { use: string; missing: string }[];
}

/**
 * The runtime's `header` block as display text. Untrusted: a description can come from the file, so each text is cut and
 * the list is capped (CWE-400); the view renders it as text (CWE-79).
 */
function adaptHeader(raw: unknown): ModelCardData["header"] {
  const h = asObj(raw);
  const headline = asStr(h?.headline);
  if (!h || !headline) return undefined;
  const facts = asArr(h.facts)
    .map(asObj)
    .flatMap((f) => {
      const label = asStr(f?.label);
      const value = asStr(f?.value);
      return label && value ? [{ label: label.slice(0, 64), value: value.slice(0, 256) }] : [];
    });
  return { headline: headline.slice(0, 200), facts: facts.slice(0, 12) };
}

/** The runtime's `part_needs` as short lines: "missing role: vae" becomes "vae". At most eight uses are shown. */
function adaptPartNeeds(raw: unknown): ModelCardData["part_needs"] {
  return asArr(raw)
    .map(asObj)
    .flatMap((n) => {
      const use = asStr(n?.capability);
      const missing = asArr(n?.missing).filter((m): m is string => typeof m === "string");
      if (!use || missing.length === 0) return [];
      const words = missing.map((m) => m.replace(/^(missing role|missing capability|one of): /, "").replace(/^alternative set \d+ missing: /, ""));
      return [{ use: use.replace(/^nx:/, "").slice(0, 64), missing: words.join(", ").slice(0, 300) }];
    })
    .slice(0, 8);
}

const STORE_BADGE: Record<string, string> = {
  "ollama-store": "Ollama store",
  "hugging-face-cache": "Hugging Face cache",
  "lm-studio-store": "LM Studio store",
  "model-folder": "Model folder",
  "comfy-subfolder": "ComfyUI folder",
  "plain-folder": "Plain folder",
};

const READINESS: Record<string, string> = {
  ready: "Runs locally now",
  "incomplete-pipeline": "Missing a component",
  "backend-missing": "Needs a backend",
  "hardware-insufficient": "Not enough memory",
  "consent-required": "Needs consent",
  "refused-unsafe": "Refused (unsafe format)",
};

type Obj = Record<string, unknown>;
const asObj = (v: unknown): Obj | undefined => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : undefined);
const asStr = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);
const asNum = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const asArr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

/** Maps a real `FitEstimate` (`verdict`, `badge_label`, `reason`, ...) to the card's fit block; passes the card shape through. */
export function adaptFit(raw: unknown): ModelCardData["fit"] {
  const f = asObj(raw);
  if (!f) return undefined;
  if ("level" in f || "badge" in f) return f as ModelCardData["fit"];
  return {
    level: asStr(f.verdict),
    badge: asStr(f.badge_label),
    headline: asStr(f.reason),
    estimated_total_bytes: asNum(f.total_estimated_bytes),
    context_len_used: asNum(f.assumed_context_tokens),
    warnings: asArr(f.assumptions).filter((x): x is string => typeof x === "string"),
  };
}

/**
 * Turns the runtime's `Explained` JSON (record, store, fit, local_status, refusal_guidance, user_label) into the Model
 * Card's data. MA-17: the card was written against demo data whose field names the runtime never sent, so against a
 * real runtime it showed no kind, store, readiness, refusal or fit badge. A payload already in the card's shape (the
 * demo bridge) is passed through unchanged.
 * Security: reads only display text; every field is type-checked, and the view renders them as text (no HTML), so a
 * crafted model header cannot inject markup (CWE-79).
 */
export function adaptExplained(raw: unknown): ModelCardData | undefined {
  const d = asObj(raw);
  if (!d) return undefined;
  if ("local_support" in d || "refusal" in d) return d as ModelCardData;
  const rec = asObj(d.record) ?? {};
  const fmt = asObj(rec.format) ?? {};
  const roles = asArr(rec.roles).map(asObj).filter((r): r is Obj => Boolean(r));
  const gov = asObj(rec.governance) ?? {};
  const store = asObj(d.store);
  const statuses = asArr(d.local_status).map(asObj).filter((r): r is Obj => Boolean(r));
  const notReady = statuses.find((s) => s.local_state !== "ready");
  const refusal = asObj(d.refusal_guidance);
  const label = asObj(d.user_label);
  // An .nxm composite has the same format id as a v2 file; the version comes from the bytes of the file.
  const version = asStr(asObj(d.sniff)?.format_version);
  const container = asStr(fmt.container);
  const conf = (c: unknown) => (typeof c === "number" ? c.toFixed(2) : asStr(c));
  return {
    header: adaptHeader(d.header),
    part_needs: adaptPartNeeds(d.part_needs),
    record: {
      primary_kind: asStr(roles[0]?.role),
      format: { primary: container === "nxm-v2" && version ? `nxm-v${version}` : container, trust: asStr(roles[0]?.trust), safety_class: asStr(fmt.safety_class) },
      // Derived tasks are what the header evidence supports; they are shown as "derived", never as verified.
      capabilities: asArr(rec.tasks).map(asObj).filter((t): t is Obj => Boolean(t && asStr(t.id))).map((t) => ({ id: String(t.id), status: "derived", confidence: conf(t.confidence), why: adaptEvidence(t.evidence) })),
      features: asArr(rec.features).map(asObj).filter((t): t is Obj => Boolean(t && asStr(t.id))).map((t) => ({ id: String(t.id), status: asStr(t.status), confidence: conf(t.confidence), why: adaptEvidence(t.evidence) })),
      unknowns: asArr(rec.unknowns).filter((x): x is string => typeof x === "string"),
      license: asStr(gov.license),
    },
    store: store ? { kind: asStr(store.kind), badge: STORE_BADGE[asStr(store.kind) ?? ""] } : undefined,
    fit: adaptFit(d.fit),
    refusal: refusal ? { code: asStr(refusal.format_id), headline: asStr(refusal.headline), detail: asStr(refusal.explanation), remediation: asStr(refusal.safe_next_step) } : null,
    local_support: statuses.length
      ? { status: notReady ? asStr(notReady.local_state) : "supported_now", badge: READINESS[asStr((notReady ?? statuses[0]).local_state) ?? ""] ?? "Local status", detail: asStr((notReady ?? statuses[0]).reason) }
      : undefined,
    ollama_capabilities: asArr(d.ollama_capabilities).filter((x): x is string => typeof x === "string"),
    user_label: label ? { display_name: asStr(label.subject_id), notes: asStr(label.note) ?? asStr(label.notes), trust: "user_label" } : null,
  };
}
