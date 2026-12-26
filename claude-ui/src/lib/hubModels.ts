/**
 * File: claude-ui/src/lib/hubModels.ts
 * Purpose: small pure helpers for Models › Discover and My Models (plan NTI-31..34): badge tones, job progress text,
 *          sort / filter of local rows, and the per-model settings form (string fields → checked settings).
 *          Kept pure so tests/hub-models.test.ts can check them without a window.
 * Inputs: bridge values (already checked by the shell). Outputs: strings and plain objects.
 * Security: the settings form applies the same ranges as the shell (claude-rust/core/src/model_prefs.rs), so the
 *           person sees the problem before sending; the shell re-checks everything (CWE-20).
 * Dependencies: ../bridge/hub-types.
 */

import type { HubFit, HubHeaderFacts, HubJob, ModelLoadSettings } from "../bridge/hub-types";

/** Context lengths offered for an exact fit (NTI-97). */
export const FIT_CONTEXTS = [4096, 8192, 32768, 131072] as const;

/** "Needs about 4.3 GB for weights + 1.2 GB for 32,768 tokens of context (from the file's header)". */
export function exactFitText(f: HubHeaderFacts): string {
  const ctx = f.kvBytesPerToken > 0 ? Math.round(f.kvBytesAtCtx / f.kvBytesPerToken) : 0;
  return `Needs about ${gb(f.residentBytes)} for weights + ${gb(f.kvBytesAtCtx)} for ${ctx.toLocaleString("en-US")} tokens of context (read from the file's header, ${gb(f.headerBytesRead)} fetched).`;
}

export function fitTone(fit: HubFit | null | undefined): "ok" | "warn" | "danger" | "neutral" {
  if (!fit) return "neutral";
  return fit.verdict === "fits" ? "ok" : fit.verdict === "tight" ? "warn" : "danger";
}

export function gb(bytes: number): string {
  return `${(bytes / 1e9).toFixed(bytes >= 10e9 ? 1 : 2)} GB`;
}

/** "42 % · 1.20 of 2.85 GB" / "Done, SHA-256 checked" / the error. */
export function jobText(j: HubJob): string {
  if (j.state === "done") return `Done, ${j.files.length} file(s) checked against the source's SHA-256`;
  if (j.state === "failed") return j.error ?? "Failed";
  if (j.state === "cancelled") return "Cancelled; partial files removed";
  const pct = j.totalBytes > 0 ? Math.floor((j.doneBytes / j.totalBytes) * 100) : 0;
  const base = `${pct} % · ${gb(j.doneBytes)} of ${gb(j.totalBytes)}`;
  if (j.state === "paused") return `Paused at ${base}`;
  if (j.state === "queued") return j.doneBytes > 0 ? `Waiting to resume at ${base}` : "Waiting";
  return base;
}

/** Which buttons a job shows. */
export function jobActions(j: HubJob): ("pause" | "resume" | "retry" | "cancel" | "remove")[] {
  switch (j.state) {
    case "running":
      return ["pause", "cancel"];
    case "queued":
      return ["pause", "cancel"];
    case "paused":
      return ["resume", "cancel"];
    case "failed":
      return ["retry", "cancel", "remove"];
    default:
      return ["remove"];
  }
}

/** The settings form's text fields. */
export interface SettingsForm {
  contextLength: string;
  ttlMinutes: string;
  temperature: string;
  topP: string;
  systemPrompt: string;
}

export function formFromSettings(s: ModelLoadSettings | undefined): SettingsForm {
  return {
    contextLength: s?.contextLength != null ? String(s.contextLength) : "",
    ttlMinutes: s?.ttlSeconds ? String(Math.round(s.ttlSeconds / 60)) : "",
    temperature: s?.temperature != null ? String(s.temperature) : "",
    topP: s?.topP != null ? String(s.topP) : "",
    systemPrompt: s?.systemPrompt ?? "",
  };
}

/** Checks the form; returns settings or the first problem. Empty fields mean "not set". */
export function settingsFromForm(f: SettingsForm): { ok: true; settings: ModelLoadSettings } | { ok: false; error: string } {
  const out: ModelLoadSettings = {};
  const int = (v: string) => (/^\d+$/.test(v.trim()) ? Number(v.trim()) : NaN);
  if (f.contextLength.trim()) {
    const n = int(f.contextLength);
    if (!(n >= 256 && n <= 1_048_576)) return { ok: false, error: "Context length must be a whole number from 256 to 1,048,576." };
    out.contextLength = n;
  }
  if (f.ttlMinutes.trim()) {
    const n = int(f.ttlMinutes);
    if (!(n >= 0 && n <= 10_080)) return { ok: false, error: "Unload after must be 0 (never) to 10,080 minutes." };
    out.ttlSeconds = n * 60;
  }
  if (f.temperature.trim()) {
    const n = Number(f.temperature);
    if (!(Number.isFinite(n) && n >= 0 && n <= 2)) return { ok: false, error: "Temperature must be from 0 to 2." };
    out.temperature = n;
  }
  if (f.topP.trim()) {
    const n = Number(f.topP);
    if (!(Number.isFinite(n) && n >= 0 && n <= 1)) return { ok: false, error: "Top-p must be from 0 to 1." };
    out.topP = n;
  }
  if (f.systemPrompt.trim()) {
    if ([...f.systemPrompt].length > 4000) return { ok: false, error: "The system prompt can be at most 4,000 characters." };
    out.systemPrompt = f.systemPrompt;
  }
  return { ok: true, settings: out };
}

/** Short chip text for saved settings ("ctx 8192 · unload 10 min · temp 0.2"). */
export function settingsChips(s: ModelLoadSettings | undefined): string[] {
  if (!s) return [];
  const out: string[] = [];
  if (s.contextLength) out.push(`ctx ${s.contextLength}`);
  if (s.ttlSeconds) out.push(`unload after ${Math.round(s.ttlSeconds / 60)} min`);
  if (s.temperature != null) out.push(`temp ${s.temperature}`);
  if (s.topP != null) out.push(`top-p ${s.topP}`);
  if (s.systemPrompt) out.push("system prompt");
  return out;
}

/** NTI-118: catalogs Discover can search (the shell refuses any other source; see claude-rust/core/src/model_sources.rs). */
export const DISCOVER_SOURCES: { value: "huggingface" | "modelscope" | "dockerhub" | "ollama" | "civitai" | "localai" | "cloud" | "kaggle"; label: string; hint: string; placeholder: string }[] = [
  { value: "huggingface", label: "Hugging Face", hint: "Search Hugging Face, or paste a huggingface.co address", placeholder: "qwen coder, Qwen/Qwen3-8B-GGUF, or https://huggingface.co/…" },
  { value: "dockerhub", label: "Docker Hub", hint: "Docker's ready-to-run models (ai/ namespace). Each tag is one download option; every file is checked against its registry digest.", placeholder: "smollm2, ai/qwen3, or https://hub.docker.com/r/ai/…" },
  { value: "ollama", label: "Ollama (by name)", hint: "Type an Ollama model name such as qwen2.5:0.5b; NEXUS pulls it from Ollama's registry and checks every file against its digest. ollama.com itself is not searched (its terms do not allow automated access).", placeholder: "qwen2.5:0.5b, llama3.2:1b, or https://ollama.com/library/…" },
  { value: "civitai", label: "Civitai (images)", hint: "Image models (checkpoints, LoRA, embeddings) from Civitai, safetensors only. Mature (18+) models are hidden unless you turn on 'Show mature (18+) models' in Settings › Privacy. Models that sexualise minors or are marked as showing real people are never shown. Every file is checked against the SHA-256 Civitai lists.", placeholder: "watercolor, pixel art, or https://civitai.com/models/…" },
  { value: "localai", label: "LocalAI gallery", hint: "A reviewed copy of the LocalAI model gallery, searched offline. Each entry opens on Hugging Face at a pinned commit; its SHA-256 was checked against both LocalAI and Hugging Face.", placeholder: "qwen, embedding, whisper…" },
  { value: "cloud", label: "Cloud (OpenRouter)", hint: "Cloud models from OpenRouter's public catalog, with context length and price. Use one through a Connection (your OpenRouter key stays in the OS key store); open-weight models also link to their local download.", placeholder: "claude, qwen, gemini…" },
  { value: "kaggle", label: "Kaggle (search only)", hint: "Search Kaggle Models and see each model's licence, frameworks and GGUF sizes. Download on Kaggle itself: Kaggle publishes no SHA-256 for its files and needs a sign-in, so NEXUS does not download from it.", placeholder: "gemma, llama, gguf…" },
  { value: "modelscope", label: "ModelScope", hint: "Search ModelScope, or paste a modelscope.cn address. Every file carries a SHA-256 that NEXUS checks.", placeholder: "qwen, Qwen/Qwen3-0.6B-GGUF, or https://www.modelscope.cn/models/…" },
];

/**
 * What the privacy switch "Search model catalogs" lets out of this computer, in the words of Settings and of the first
 * setup. One text for both places, so that they cannot differ. A test keeps every catalog of [`DISCOVER_SOURCES`] in it.
 * SECURITY: the person decides on this sentence, so it names every receiver of the search words (CWE-359, NIST PT-5).
 */
export const CATALOG_SEARCH_SENDS =
  "Sends the words you type in Models › Get models and Discover to the catalogs you search there: Hugging Face (or your mirror of it), Docker Hub, ModelScope, Civitai, Kaggle and Ollama's registry. For cloud models it loads OpenRouter's whole list, without your words. The LocalAI gallery is searched on this computer. Each service you search also sees your internet address, as with any website. Nothing about your chats, files or settings is sent.";

/**
 * NTI-118: merges result lists from several sources into one list. Rows keep their own `source` tag, so the same
 * `owner/name` on two sources stays two rows (their files can differ). With sort "downloads" or "likes" the merged
 * list is ordered by that count; otherwise the lists are interleaved so no source is pushed off the page.
 * @param lists one result list per source, in chip order.
 * @param sort the sort the person picked.
 * @param max the most rows kept (the shell's per-source cap is 50).
 */
export function mergeSourceResults<T extends { id: string; source?: string; downloads: number; likes: number }>(lists: T[][], sort: string, max = 100): T[] {
  const seen = new Set<string>();
  const out: T[] = [];
  const push = (r: T) => {
    const key = `${r.source ?? "huggingface"}\u0000${r.id}`;
    if (!seen.has(key)) { seen.add(key); out.push(r); }
  };
  if (sort === "downloads" || sort === "likes") {
    lists.flat().sort((a, b) => (sort === "likes" ? b.likes - a.likes : b.downloads - a.downloads)).forEach(push);
  } else {
    const longest = Math.max(0, ...lists.map((l) => l.length));
    for (let i = 0; i < longest; i++) for (const l of lists) if (l[i]) push(l[i]);
  }
  return out.slice(0, max);
}

/** NTI-118: display name of a source id (unknown ids are shown as given). */
/** NTI-125: a price per million tokens for the Cloud tab ("free", "$0.15", "varies"). */
/**
 * NTI-130: the NGC catalog search page for `words` (link-out only; NEXUS lists and downloads nothing from NGC).
 * @param words what the person typed (trimmed, at most 200 characters, URL-encoded).
 * @returns a fixed https address on catalog.ngc.nvidia.com.
 * Security: fixed host on the open-external allow-list; the words only ever form one encoded query value (CWE-601).
 */
export function ngcSearchUrl(words: string): string {
  const q = words.trim().slice(0, 200);
  return q ? `https://catalog.ngc.nvidia.com/search?query=${encodeURIComponent(q)}` : "https://catalog.ngc.nvidia.com/models";
}

export function priceText(perM: number | null | undefined): string {
  if (perM == null) return "varies";
  if (perM === 0) return "free";
  return `$${perM < 1 ? String(Number(perM.toFixed(3))) : perM.toFixed(2)}`;
}

export function sourceLabel(source: string | undefined): string {
  if (!source || source === "huggingface") return "Hugging Face";
  return DISCOVER_SOURCES.find((s) => s.value === source)?.label ?? source;
}

/** NTI-116: capability filter choices (vision and embedding use the Hub task; tool use and reasoning use uploader tags). */
export const CAPABILITY_OPTIONS = [
  { value: "", label: "Any capability" },
  { value: "vision", label: "Vision" },
  { value: "embedding", label: "Embedding" },
  { value: "tools", label: "Tool use (tagged)" },
  { value: "reasoning", label: "Reasoning (tagged)" },
  // NTI-127: modalities beyond chat (the source's task field).
  { value: "rerank", label: "Rerank" },
  { value: "speech-to-text", label: "Speech to text" },
  { value: "text-to-speech", label: "Text to speech" },
  { value: "image", label: "Image generation" },
  { value: "video", label: "Video generation" },
];

/** NTI-127: format choices (same values as claude-rust/core/src/hub.rs check_format). */
export const FORMAT_OPTIONS = [
  { value: "gguf", label: "GGUF" },
  { value: "safetensors", label: "safetensors" },
  { value: "mlx", label: "MLX" },
  { value: "onnx", label: "ONNX" },
  { value: "gptq", label: "GPTQ" },
  { value: "awq", label: "AWQ" },
  { value: "fp8", label: "FP8" },
  { value: "diffusers", label: "Diffusion pipeline" },
  { value: "lora", label: "LoRA adapter" },
  { value: "any", label: "Any format" },
];

/** NTI-127: sort choices (same values as check_sort). */
export const SORT_OPTIONS = [
  { value: "downloads", label: "Most downloads" },
  { value: "likes", label: "Most likes" },
  { value: "lastModified", label: "Recently updated" },
  { value: "trending", label: "Trending" },
  { value: "newest", label: "Newest" },
];

/** NTI-127: "fits this PC" choices. */
export const FIT_FILTER_OPTIONS = [
  { value: "", label: "Any size for this PC" },
  { value: "fits", label: "Fits this PC (Q4 estimate)" },
  { value: "tight", label: "Fits or tight" },
];

/** Parameter count as "7.6B" / "494M" (empty when unknown). */
export function paramsText(n: number | null | undefined): string {
  if (!n || n <= 0) return "";
  if (n >= 1e9) return `${(n / 1e9).toFixed(n >= 1e10 ? 0 : 1)}B`;
  return `${Math.round(n / 1e6)}M`;
}

/**
 * NTI-127: reads a parameter bound typed in billions. Empty means no bound; anything else must be a number from
 * 0 to 10,000 (the shell checks again).
 * @returns the number, undefined for empty, or null when invalid.
 */
export function parseBillions(text: string): number | undefined | null {
  const t = text.trim();
  if (!t) return undefined;
  const n = Number(t);
  return Number.isFinite(n) && n >= 0 && n <= 10_000 ? n : null;
}

/** NTI-127: one saved Discover search. `seenAt` is when its results were last shown (for "new" marks). */
export interface SavedSearch {
  name: string;
  query: string;
  source: string;
  format: string;
  sort: string;
  opts: Record<string, unknown>;
  seenAt: number;
}

/** Most saved searches kept. */
export const MAX_SAVED_SEARCHES = 20;

/**
 * NTI-127: checks saved searches read back from window storage (which a person or another script could edit):
 * keeps only well-formed entries with short strings, at most MAX_SAVED_SEARCHES.
 * Security: untrusted JSON is shape-checked, never evaluated; strings are capped (CWE-20, CWE-400).
 */
export function cleanSavedSearches(raw: unknown): SavedSearch[] {
  if (!Array.isArray(raw)) return [];
  const str = (v: unknown, max: number) => (typeof v === "string" ? v.slice(0, max) : "");
  return raw
    .filter((r): r is Record<string, unknown> => !!r && typeof r === "object" && !Array.isArray(r))
    .map((r) => ({
      name: str(r.name, 60),
      query: str(r.query, 200),
      source: str(r.source, 20) || "huggingface",
      format: str(r.format, 20) || "gguf",
      sort: str(r.sort, 20) || "downloads",
      opts: cleanOpts(r.opts),
      seenAt: typeof r.seenAt === "number" && Number.isFinite(r.seenAt) ? r.seenAt : 0,
    }))
    .filter((r) => r.name)
    .slice(0, MAX_SAVED_SEARCHES);
}

/** Keeps only the known search option fields, with the right types (the shell checks the values again). */
function cleanOpts(raw: unknown): Record<string, unknown> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const r = raw as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  if (typeof r.author === "string") out.author = r.author.slice(0, 60);
  if (typeof r.capability === "string") out.capability = r.capability.slice(0, 20);
  if (Array.isArray(r.licences)) out.licences = r.licences.filter((x): x is string => typeof x === "string").map((x) => x.slice(0, 40)).slice(0, 64);
  if (typeof r.commercial === "boolean") out.commercial = r.commercial;
  if (typeof r.ungated === "boolean") out.ungated = r.ungated;
  for (const k of ["paramsMin", "paramsMax"]) if (typeof r[k] === "number" && Number.isFinite(r[k])) out[k] = r[k];
  if (typeof r.fits === "string") out.fits = r.fits.slice(0, 10);
  return out;
}

/** Window storage slots for Discover (no secrets: search words and filter choices only). */
const SAVED_SLOT = "nexus.discover.saved.v1";
const ACCEPTED_SLOT = "nexus.discover.licences.v1";

/** The minimal storage Discover needs (localStorage, or a fake in tests). */
export type DiscoverStore = { getItem(key: string): string | null; setItem(key: string, value: string): void };

function discoverStore(): DiscoverStore | null {
  try {
    return typeof window !== "undefined" && window.localStorage ? window.localStorage : null;
  } catch {
    return null;
  }
}

function readJson(store: DiscoverStore | null, slot: string): unknown {
  try {
    const t = store?.getItem(slot);
    // SECURITY: size cap before parsing untrusted stored text (CWE-400).
    return t && t.length <= 256 * 1024 ? JSON.parse(t) : null;
  } catch {
    return null;
  }
}

/** NTI-127: the saved searches. */
export function loadSavedSearches(store: DiscoverStore | null = discoverStore()): SavedSearch[] {
  return cleanSavedSearches(readJson(store, SAVED_SLOT));
}

/** NTI-127: stores the saved searches (cleaned and capped first). */
export function storeSavedSearches(list: SavedSearch[], store: DiscoverStore | null = discoverStore()): SavedSearch[] {
  const clean = cleanSavedSearches(list);
  try {
    store?.setItem(SAVED_SLOT, JSON.stringify(clean));
  } catch {
    // Storage full or blocked: the list lives for this session only.
  }
  return clean;
}

/** NTI-127: the licence ids the person ticked as accepted in Discover. */
export function loadAcceptedLicences(store: DiscoverStore | null = discoverStore()): string[] {
  const v = readJson(store, ACCEPTED_SLOT);
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && /^[A-Za-z0-9.+-]{1,40}$/.test(x)).slice(0, 64) : [];
}

/** NTI-127: stores the accepted licence ids. */
export function storeAcceptedLicences(ids: string[], store: DiscoverStore | null = discoverStore()): void {
  try {
    store?.setItem(ACCEPTED_SLOT, JSON.stringify(ids.slice(0, 64)));
  } catch {
    // Session only.
  }
}

/** NTI-127: true when a row changed after the saved search was last shown ("new since my last visit"). */
export function isNewSince(updatedAt: string, seenAt: number): boolean {
  const t = Date.parse(updatedAt);
  return seenAt > 0 && Number.isFinite(t) && t > seenAt;
}

/** NTI-117: largest model.yaml the window reads (the shell's cap, claude-rust/core/src/model_yaml.rs). */
export const MAX_MODEL_YAML_BYTES = 64 * 1024;

/** One line of facts from a model.yaml summary, e.g. "8B · qwen3 · gguf, safetensors · 40,960 ctx · tools · needs 4.6 GB". */
export function modelYamlFacts(y: { metadata: { params: string[]; architectures: string[]; formats: string[]; contextLengths: number[]; toolUse: boolean | string | null; vision: boolean | string | null; minMemoryBytes: number | null } }): string {
  const m = y.metadata;
  const parts = [m.params.join("/"), m.architectures.join("/"), m.formats.join(", ")];
  if (m.contextLengths.length) parts.push(`${Math.max(...m.contextLengths).toLocaleString("en-US")} ctx`);
  if (m.toolUse === true) parts.push("tools");
  if (m.vision === true) parts.push("vision");
  if (m.minMemoryBytes) parts.push(`needs ${(m.minMemoryBytes / 1e9).toFixed(1)} GB`);
  return parts.filter(Boolean).join(" · ");
}

/**
 * The runtime's `GET /nexus/models/fit` answer (nexus-detect `FitEstimate`), the fields the window reads.
 * PC finding 2026-12-13: the window read made-up names (`estimated_total_bytes`, `badge`, `headline`,
 * `context_len_used`) and showed "About 0 B"; these are the runtime's real field names.
 */
export interface RuntimeFitEstimate {
  badge_label?: string;
  reason?: string;
  total_estimated_bytes?: number;
  assumed_context_tokens?: number;
}

/**
 * The one-line "Estimate memory" text for a fit answer, or null when the answer has no estimate.
 * @param data the bridge's runtimeModels.estimate data (`{fit: FitEstimate, ...}`), untrusted shape.
 * @param fmt byte formatter (the UI's fmtBytes).
 * @param ctx the context length the person typed, shown when the runtime does not say which it assumed.
 */
export function fitEstimateText(data: unknown, fmt: (n: number) => string, ctx?: number): string | null {
  const fit = (data as { fit?: RuntimeFitEstimate } | null)?.fit;
  const total = Number(fit?.total_estimated_bytes);
  if (!fit || !Number.isFinite(total) || total <= 0) return null;
  const tokens = Number(fit.assumed_context_tokens);
  const at = Number.isFinite(tokens) && tokens > 0 ? `${tokens.toLocaleString("en-US")} tokens` : ctx ? `${ctx.toLocaleString("en-US")} tokens` : "the default context";
  const label = typeof fit.badge_label === "string" ? fit.badge_label.slice(0, 80) : "";
  const reason = typeof fit.reason === "string" ? fit.reason.slice(0, 300) : "";
  return [label ? `${label}.` : "", reason, `About ${fmt(total)} at ${at}.`].filter(Boolean).join(" ");
}

/** What the chat sends with a message: temperature, top-p and system prompt (undefined = do not send the field). */
export interface ChatSettings {
  temperature: number;
  topP: number | undefined;
  systemPrompt: string;
}

/** Values the person typed or a preset set for this window; `null` = nothing typed, so the saved value counts. */
export interface ChatTyped {
  temperature: string | null;
  topP: string | null;
  systemPrompt: string | null;
}

/** The chat's top-p when neither the person nor the model's saved settings give one. */
export const DEFAULT_TOP_P = 0.92;

/** The saved settings of `model`: My Models may save them under the listed name, the chat uses the same list, but one
 *  side can carry the container suffix or Ollama's `:latest`. */
export function savedFor(all: Record<string, ModelLoadSettings>, model: string): ModelLoadSettings | undefined {
  const names = [model, `${model}.nxm`, model.replace(/\.nxm$/, ""), `${model}:latest`, model.replace(/:latest$/, "")];
  // Own keys only: a model called "constructor" must not find a method of the object (CWE-1321).
  const hit = names.find((n) => Object.hasOwn(all, n));
  return hit === undefined ? undefined : all[hit];
}

/**
 * The settings a message is sent with. Order: typed in the chat window, saved for the model (My Models), then the
 * app's default. A typed value outside its range is ignored, as before (CWE-20).
 */
export function chatSettings(typed: ChatTyped, saved: ModelLoadSettings | undefined, defaultTemperature: number): ChatSettings {
  const num = (text: string | null, ok: (n: number) => boolean) => {
    const n = text === null || !text.trim() ? NaN : Number(text);
    return Number.isFinite(n) && ok(n) ? n : undefined;
  };
  return {
    temperature: num(typed.temperature, (n) => n >= 0 && n <= 2) ?? saved?.temperature ?? defaultTemperature,
    topP: num(typed.topP, (n) => n > 0 && n <= 1) ?? (typed.topP === null ? saved?.topP || DEFAULT_TOP_P : undefined),
    systemPrompt: typed.systemPrompt ?? saved?.systemPrompt ?? "",
  };
}
