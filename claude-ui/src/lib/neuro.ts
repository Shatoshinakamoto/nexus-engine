/**
 * File: claude-ui/src/lib/neuro.ts
 * Purpose: Shapes and form helpers for the Runtime → Speed (Neuro-Synaptic) tab (NNS-13,
 *          docs/roadmap/NEURO-SYNAPTIC-PLAN.md): the runtime's per-model settings shape, the gate choices shown to the
 *          person, and the `neuroSet` body builder that checks values with the runtime's own ranges
 *          (crates/nexus-runtime/src/neuro_gate.rs `ActivationGate::parse_mode`, `MIN_EXPERT_MASS`).
 * Inputs: form values from the person; settings from `GET /v1/nexus/neuro`.
 * Outputs: `neuroSet` bodies with only `model`, `gate` and `expert_mass`; readable error strings.
 * Security: allow-listed gate kinds and numeric ranges only (CWE-20, CWE-915); model names use the runtime's name
 *           rule so a path is never sent (CWE-22). The runtime validates everything again. No network here.
 * Dependencies: none.
 */

/** One loaded model's Neuro-Synaptic settings, as `GET /v1/nexus/neuro` returns them. */
export interface NeuroModelSettings {
  model: string;
  /** Gate setting text, e.g. `off`, `sffn=0.5`, `profile` or `calibrate=0.05` (internal, read only). */
  gate: string;
  /** Expert mass (MoE models), or null when off. */
  expert_mass: number | null;
  moe: boolean;
  profile: { layers: number; mean_in_keep: number; mean_down_keep: number; eps: number; tokens: number } | null;
  sparse_copies_bytes: number;
}

/** Gate kinds the desktop offers. `calibrate` is internal to the runtime and never offered (it is refused anyway). */
export const GATE_KINDS = [
  { value: "off", label: "Off (full model)", hint: "Every part of the model runs. Answers are exactly the model's own." },
  // The numbers come from the measurements in docs/roadmap/NEURO-SYNAPTIC-PLAN.md (sections 7.3 and 7.9).
  { value: "sffn", label: "Skip quiet FFN work (sffn)", hint: "Skips the weakest feed-forward activations, which usually makes answers worse. Measured perplexity at 0.5 (lower is better): 13.33 to 13.50 on Qwen3-Coder-30B, 12.40 to 14.27 on gpt-oss-20b, 19.65 to 29.50 on Qwen2.5 0.5B. The two large models were not faster with it." },
  { value: "pred", label: "Skip weak neurons (pred)", hint: "The gate projection picks the strongest neurons; only those run. Measured on Phi-4-mini: 0.75 was 8% faster for +4% perplexity." },
  { value: "sdown", label: "Skip quiet down-projection work (sdown)", hint: "Like sffn but only in the last FFN step; smaller effect on answers." },
  { value: "profile", label: "Use the model's signed profile", hint: "Per-layer levels measured for this model (.nxn profile). Needs a profile installed." },
  { value: "keep", label: "Keep top channels (keep)", hint: "Research setting: keeps a fraction of FFN channels." },
  { value: "ekeep", label: "Keep top elements (ekeep)", hint: "Research setting: keeps a fraction of FFN elements." },
  { value: "tau", label: "Threshold (tau)", hint: "Research setting: drops activations below tau times the mean." },
] as const;
export type GateKind = (typeof GATE_KINDS)[number]["value"];

/** Same limits as the runtime (neuro_gate.rs). */
export const MIN_KEEP = 0.05;
export const MAX_TAU = 4;
export const MIN_EXPERT_MASS = 0.5;

/** Splits a runtime gate setting into the form's kind and value. Unknown or internal settings show as read only. */
export function parseGate(setting: string): { kind: GateKind; value: string } | { readOnly: string } {
  const t = setting.trim();
  if (t === "off" || t === "profile") return { kind: t, value: "" };
  const [k, v] = t.split("=", 2);
  if (v !== undefined && GATE_KINDS.some((g) => g.value === k) && k !== "off" && k !== "profile") return { kind: k as GateKind, value: v };
  return { readOnly: t.slice(0, 64) };
}

/** Same rule as the runtime's `validate_model_name`: letters, digits, `.`, `_`, `-`, 1..=128 chars, no leading `.`, no `..`. */
const MODEL_NAME = /^(?!\.)(?!.*\.\.)[A-Za-z0-9._-]{1,128}$/;

/**
 * Builds a `neuroSet` body.
 * @param model loaded model name (as listed by the runtime).
 * @param kind gate kind from GATE_KINDS.
 * @param value gate number as typed (ignored for `off` / `profile`).
 * @param mass expert mass as typed; empty string turns it off. Pass `undefined` to leave it unchanged.
 * @param hasProfile false when the model has no signed profile installed; `profile` is then refused.
 * @returns the body, or an error the form shows.
 * Security: allow-listed kinds and ranges (CWE-20); the model name is checked so a path never reaches the runtime.
 */
export function neuroBody(
  model: string,
  kind: string,
  value: string,
  mass: string | undefined,
  hasProfile = true,
): { body: { model: string; gate: string; expert_mass?: number | null } } | { error: string } {
  if (!MODEL_NAME.test(model)) return { error: "Choose a loaded model." };
  if (!GATE_KINDS.some((g) => g.value === kind)) return { error: "Choose a gate setting." };
  // PRC-27 (PC 2026-12-22): `profile` was sent and shown as applied for a model with no profile. The runtime
  // refuses it too; this only gives the reason before the confirmation question (CWE-20).
  if (kind === "profile" && !hasProfile) return { error: "This model has no signed profile installed. Choose another gate setting." };
  let gate: string = kind;
  if (kind !== "off" && kind !== "profile") {
    const v = Number(value.trim());
    if (value.trim() === "" || !Number.isFinite(v)) return { error: "Enter a number for the gate level." };
    if (kind === "tau" ? v < 0 || v > MAX_TAU : v < MIN_KEEP || v > 1) {
      return { error: kind === "tau" ? `tau must be between 0 and ${MAX_TAU}.` : `The level must be between ${MIN_KEEP} and 1.` };
    }
    gate = `${kind}=${v}`;
  }
  const body: { model: string; gate: string; expert_mass?: number | null } = { model, gate };
  if (mass !== undefined) {
    const m = mass.trim();
    if (m === "") body.expert_mass = null;
    else {
      const v = Number(m);
      if (!Number.isFinite(v) || v < MIN_EXPERT_MASS || v > 1) return { error: `Expert mass must be between ${MIN_EXPERT_MASS} and 1, or empty for off.` };
      body.expert_mass = v;
    }
  }
  return { body };
}
