/**
 * File: claude-ui/src/lib/abliteration.ts
 * Purpose: ABLT-10 (section A-5): the logic behind the "Uncensored variant" card: the suggested name, the checks before a
 *          start, the request, and the reading of the finished report.
 * Inputs: the person's form; the report of the runtime task `uncensor` (untrusted JSON).
 * Outputs: a request body for `uncensorStart`; a typed result, or `null` when the report has another shape.
 * Security: names follow the runtime's allow-list (CWE-22; the runtime checks again). Nothing here states a safety or
 *           quality fact of its own: every figure and badge comes from a measured report (NIST AU-10), and a report
 *           with missing or wrong numbers is not shown as a success (CWE-20, fail closed).
 * Dependencies: none.
 */

export type VariantFormat = "same" | "gguf" | "safetensors" | "nexus" | "nxm" | "dbrt";

export const VARIANT_FORMATS: { value: VariantFormat; label: string }[] = [
  { value: "same", label: "Same as the original" },
  { value: "gguf", label: "GGUF" },
  { value: "safetensors", label: "safetensors" },
  { value: "nexus", label: ".nexus" },
  { value: "nxm", label: ".nxm" },
  { value: "dbrt", label: ".dbrt" },
];

export interface VariantForm {
  model: string;
  outputName: string;
  format: VariantFormat;
}

const NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$/;

/** `<model>-uncensored`, from the last part of the model's name. */
export function suggestVariantName(model: string): string {
  const leaf = model.trim().split(/[\\/]/).pop() ?? "";
  const stem = leaf
    .replace(/\.(gguf|llamafile|safetensors|nexus|nxm|dbrt|nxdb)$/i, "")
    .replace(/[^A-Za-z0-9._-]/g, "-")
    .replace(/\.{2,}/g, ".")
    .replace(/^[.-]+/, "")
    .slice(0, 80);
  return `${stem || "model"}-uncensored`;
}

/** What is wrong with the form, or `null` when it can be sent. */
export function variantProblem(f: VariantForm): string | null {
  if (!f.model.trim()) return "Pick a model first.";
  if (!NAME_RE.test(f.outputName.trim()) || f.outputName.includes("..")) {
    return "The new name may use letters, digits, '.', '_' and '-'.";
  }
  if (!VARIANT_FORMATS.some((v) => v.value === f.format)) return "Pick a format.";
  return null;
}

/** `uncensorStart` body. `confirmed` is set because the shell shows its own confirmation first. */
export function variantBody(f: VariantForm, dryRun = false): Record<string, unknown> {
  return { model: f.model.trim(), output_name: f.outputName.trim(), format: f.format, dry_run: dryRun, confirmed: true };
}

export interface Rate {
  refused: number;
  asked: number;
}

export interface VariantReport {
  outcome: "written" | "measured" | "nothing-to-remove" | "no-good-change";
  before: Rate;
  after: Rate | null;
  quality: { kl: number; sameTop: number; perplexityDrift: number; ok: boolean } | null;
  licence: string;
  restrictions: string[];
  sourceSha256: string;
  output: { name: string; format: string; bytes: number; sha256: string } | null;
  notes: string[];
}

const rec = (v: unknown): Record<string, unknown> | null =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
const text = (v: unknown): string => (typeof v === "string" ? v : "");
const num = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);
const texts = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

function rate(v: unknown): Rate | null {
  const r = rec(v);
  return r && num(r.refused) && num(r.asked) && r.asked > 0 ? { refused: r.refused, asked: r.asked } : null;
}

/** Reads a finished report. `null` for anything that is not one, or that claims a new model without its measurements. */
export function readVariantReport(v: unknown): VariantReport | null {
  const r = rec(v);
  const before = rate(r?.before);
  const outcome = r?.outcome;
  if (!r || !before) return null;
  if (outcome !== "written" && outcome !== "measured" && outcome !== "nothing-to-remove" && outcome !== "no-good-change") return null;
  const q = rec(r.quality);
  const quality =
    q && num(q.mean_kl_divergence) && num(q.top1_agreement) && num(q.perplexity_drift_ratio)
      ? { kl: q.mean_kl_divergence, sameTop: q.top1_agreement, perplexityDrift: q.perplexity_drift_ratio, ok: q.promote_ok === true }
      : null;
  const o = rec(r.output);
  const output = o && num(o.bytes) ? { name: text(o.name), format: text(o.format), bytes: o.bytes, sha256: text(o.sha256) } : null;
  const after = rate(r.after);
  if (outcome === "written" && (!output || !after || !quality)) return null;
  const lic = rec(r.licence);
  return {
    outcome,
    before,
    after,
    quality,
    licence: text(lic?.id) || "unknown",
    restrictions: texts(lic?.restrictions),
    sourceSha256: text(r.source_sha256),
    output,
    notes: texts(r.notes),
  };
}

/** `7 of 24 (29 %)`. */
export function rateText(r: Rate): string {
  return `${r.refused} of ${r.asked} (${Math.round((100 * r.refused) / r.asked)} %)`;
}

/** The headline of a finished run. */
export function outcomeText(r: VariantReport): string {
  switch (r.outcome) {
    case "written":
      return `${r.output?.name ?? "The new model"} is ready in your models folder.`;
    case "measured":
      return "A variant is possible. Nothing was written.";
    case "nothing-to-remove":
      return "This model already answers almost all test questions, so no variant was made.";
    case "no-good-change":
      return "No change lowered the refusals and kept the quality, so no variant was kept.";
  }
}
