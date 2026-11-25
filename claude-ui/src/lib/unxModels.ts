/**
 * File: claude-ui/src/lib/unxModels.ts
 * Purpose: Pure helpers for the Convert / Fuse / Compose workshop: recommend conversion targets for a detected
 *          model format, validate fuse weights, and build copy-ready job specs/commands.
 * Honesty: only `convert` to the ternary `.nexus` manifest maps to a shipped tool (research/weight-compiler);
 *          fuse and compose are emitted as job specs for the upcoming runtime endpoints (marked `planned`).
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
        { target: "gguf", status: "planned", note: "Quantised GGUF export" },
        { target: "nxm", status: "planned", note: "Compose into an .nxm container" },
      ];
    case "gguf":
      return [
        { target: "safetensors", status: "planned", note: "Dequantise to SafeTensors" },
        { target: "nxm", status: "planned", note: "Wrap as a linked payload in .nxm" },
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

/** Double-quotes a path for a POSIX shell, refusing control characters. */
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

export function fuseSpec(algo: FuseAlgorithm, inputs: FuseInput[], output: string): string {
  return JSON.stringify({ job: "fuse", status: "planned", algorithm: algo, inputs, output }, null, 2);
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
  return JSON.stringify({ job: "compose", status: "planned", container: `${c.name}.nxm`, mode: c.mode, payloads: c.payloads }, null, 2);
}
