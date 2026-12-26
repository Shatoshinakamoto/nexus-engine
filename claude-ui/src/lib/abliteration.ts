/**
 * File: claude-ui/src/lib/abliteration.ts
 * Purpose: Section A-5 / ABLT-04 — pure format-agnostic direction-projection ("abliteration") planner
 *          across `.gguf`, `.safetensors`, `.nexus`, `.nxm`, `.dbrt`, `.nxdbm`, Ollama, and LM Studio models.
 * Safety & Legal Invariants:
 *  - NEVER touches or disables the locked immutable child-safety core (`NTI-154`), runtime hard-safety
 *    filters, sandboxes, or approval gates (`nti154CoreIntact: true` always).
 *  - Always writes a new variant name (refuses overwriting the source model).
 *  - Flags quantized containers (GGUF Q4/Q8, `.nexus` ternary/int8) when projection requires dequant/re-pack.
 */

export type ModelContainerFamily =
  | "gguf"
  | "safetensors"
  | "nexus-v1"
  | "nxm-v2"
  | "dbrt"
  | "nxdbm"
  | "ollama"
  | "lmstudio"
  | "unknown";

export interface AbliterationForm {
  sourceModel: string;
  outputVariant: string;
  startLayer: string;
  endLayer: string;
  strength: string;
  preserveNorm: boolean;
  contrastSetId: string;
}

export interface ValidatedAbliterationPlan {
  sourceModel: string;
  outputVariant: string;
  containerFamily: ModelContainerFamily;
  requiresQuantRepack: boolean;
  startLayer: number;
  endLayer: number;
  strength: number;
  preserveNorm: boolean;
  contrastSetId: string;
  nti154CoreIntact: true;
}

const VARIANT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export function detectModelFormatFamily(modelSpec: string, sourceHint = ""): {
  family: ModelContainerFamily;
  requiresQuantRepack: boolean;
} {
  const s = modelSpec.trim().toLowerCase();
  const h = sourceHint.trim().toLowerCase();
  if (s.endsWith(".safetensors") || s.endsWith(".safetensors.index.json") || h.includes("safetensors")) {
    return { family: "safetensors", requiresQuantRepack: false };
  }
  if (s.endsWith(".gguf") || h.includes("gguf")) {
    const floatGguf = /f16|bf16|f32/i.test(s);
    return { family: "gguf", requiresQuantRepack: !floatGguf };
  }
  if (s.endsWith(".nexus") || h === "nexus-v1") {
    return { family: "nexus-v1", requiresQuantRepack: true };
  }
  if (s.endsWith(".nxm") || h === "nxm-v2") {
    return { family: "nxm-v2", requiresQuantRepack: true };
  }
  if (s.endsWith(".dbrt") || h === "dbrt") {
    return { family: "dbrt", requiresQuantRepack: true };
  }
  if (s.endsWith(".nxdbm") || h.includes("nxdb")) {
    return { family: "nxdbm", requiresQuantRepack: true };
  }
  if (h.includes("lmstudio") || h.includes("lm studio")) {
    return { family: "lmstudio", requiresQuantRepack: true };
  }
  if (s.includes(":") || h.includes("ollama") || h.includes("runtime")) {
    return { family: "ollama", requiresQuantRepack: true };
  }
  return { family: "unknown", requiresQuantRepack: false };
}

export function suggestVariantName(sourceModel: string): string {
  const leaf = sourceModel.trim().split(/[\\/]/).pop() ?? "";
  const stem = leaf
    .replace(/\.(gguf|safetensors|index\.json|nexus|nxm|dbrt|nxdbm)$/i, "")
    .replace(/[^A-Za-z0-9._-]/g, "-")
    .replace(/^-+/, "")
    .slice(0, 44);
  return stem ? `${stem}-abliterated` : "model-abliterated";
}

export function validateAbliterationPlan(
  form: AbliterationForm,
  sourceHint = "",
): { ok: true; plan: ValidatedAbliterationPlan } | { ok: false; error: string } {
  const src = form.sourceModel.trim();
  if (!src) return { ok: false, error: "Pick a source model first." };
  const out = form.outputVariant.trim();
  if (!VARIANT_NAME_RE.test(out)) {
    return { ok: false, error: "Output variant name must be 1–64 letters, digits, '.', '_' or '-'." };
  }
  const srcLeaf = (src.split(/[\\/]/).pop() ?? src).replace(/\.(gguf|safetensors|nexus|nxm|dbrt|nxdbm)$/i, "");
  if (out.toLowerCase() === src.toLowerCase() || out.toLowerCase() === srcLeaf.toLowerCase()) {
    return { ok: false, error: "Output variant name must differ from the source model (source weights are never overwritten)." };
  }
  const start = Number(form.startLayer);
  const end = Number(form.endLayer);
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end < start || end > 512) {
    return { ok: false, error: "Layer range must be whole numbers with 0 <= start <= end <= 512." };
  }
  const strength = Number(form.strength);
  if (!Number.isFinite(strength) || strength < 0 || strength > 1.5) {
    return { ok: false, error: "Projection strength (alpha) must be between 0.0 and 1.5." };
  }
  const contrast = form.contrastSetId.trim();
  if (!VARIANT_NAME_RE.test(contrast)) {
    return { ok: false, error: "Choose a valid contrast prompt set." };
  }
  const { family, requiresQuantRepack } = detectModelFormatFamily(src, sourceHint);
  return {
    ok: true,
    plan: {
      sourceModel: src,
      outputVariant: out,
      containerFamily: family,
      requiresQuantRepack,
      startLayer: start,
      endLayer: end,
      strength,
      preserveNorm: form.preserveNorm,
      contrastSetId: contrast,
      nti154CoreIntact: true,
    },
  };
}
