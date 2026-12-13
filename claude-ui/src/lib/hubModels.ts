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
export const DISCOVER_SOURCES: { value: "huggingface" | "modelscope"; label: string; hint: string; placeholder: string }[] = [
  { value: "huggingface", label: "Hugging Face", hint: "Search Hugging Face, or paste a huggingface.co address", placeholder: "qwen coder, Qwen/Qwen3-8B-GGUF, or https://huggingface.co/…" },
  { value: "modelscope", label: "ModelScope", hint: "Search ModelScope, or paste a modelscope.cn address. Every file carries a SHA-256 that NEXUS checks.", placeholder: "qwen, Qwen/Qwen3-0.6B-GGUF, or https://www.modelscope.cn/models/…" },
];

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
];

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
