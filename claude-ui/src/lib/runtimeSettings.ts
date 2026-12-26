/**
 * File: claude-ui/src/lib/runtimeSettings.ts
 * Purpose: Runtime › Overview: sorts the runtime's saved settings into those that change how it runs a model today and
 *          those it only saves, so the page never shows a saved number as if the runtime used it.
 * Inputs: `runtime_config` and `effects` from `GET /v1/nexus/runtime/config` (untrusted text and numbers).
 * Outputs: label and value pairs as plain text. The GPU offload share is left out: no code uses it.
 * Trust boundary: an answer of the runtime enters the page here. An older runtime sends no `effects`.
 * Security: values become text only and React shows them as text (CWE-79); without `effects` nothing is said to be in
 *           use, so a missing field can never turn into a promise (NIST SI-10). No network here.
 * Dependencies: none.
 */

/** The saved settings the page shows (`RuntimeTuningConfig` in crates/nexus-runtime/src/server.rs). */
export interface RuntimeSettings {
  active_mode: string;
  quality_tier: string;
  compute_backend: string;
  context_tokens: number;
  threads: number;
  batch_size: number;
  kv_cache_dtype: string;
  ram_budget_mb: number;
  speculative_decoding: boolean;
  zero_skipping_enabled: boolean;
  default_max_tokens: number;
  default_temperature: number;
}

/** What the saved settings do in the running runtime (`runtime_config_effects` in the same Rust file). */
export interface RuntimeSettingsEffects {
  /** Names of settings that are saved and that nothing reads yet. */
  saved_not_used_yet: string[];
  /** Threads one calculation shares now. */
  threads_in_use: number;
  /** True when the saved thread count differs from the one in use. */
  threads_after_restart: boolean;
  /** `off`, `prompt-lookup`, `suffix`, `early-exit` or `mtp`. */
  speculative_decoding_in_use: string;
}

/** A label and its value, as `KeyValues` takes them. */
export type SettingRow = [string, string];

const number = (n: number): string => (Number.isFinite(n) ? new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 }).format(n) : "—");
const onOff = (v: boolean): string => (v ? "On" : "Off");

/** Drafting in words: what runs now, and the saved switch when it says something else. */
function draftingText(saved: boolean, inUse: string): string {
  const now = inUse === "off" ? "Off" : `On (${inUse.slice(0, 32)})`;
  if (saved === (inUse !== "off")) return now;
  return `${now}; saved: ${onOff(saved).toLowerCase()}. A start setting of the runtime decides`;
}

/**
 * Sorts the settings.
 * @param c the saved settings. @param modeText the mode in words.
 * @param e what they do now, or undefined for a runtime that does not say it.
 * @returns `used`: rows that change how the runtime works; `savedOnly`: rows that are saved and change nothing yet.
 * Mode and quality tier stand in `savedOnly`: the runtime repeats them in its answers and does nothing else with them.
 */
export function settingRows(c: RuntimeSettings, modeText: string, e?: RuntimeSettingsEffects): { used: SettingRow[]; savedOnly: SettingRow[] } {
  const used: SettingRow[] = [];
  const savedOnly: SettingRow[] = [
    ["Mode", modeText],
    ["Quality tier", c.quality_tier],
  ];
  if (e) {
    used.push(["Threads", e.threads_after_restart ? `${number(e.threads_in_use)} now; ${number(c.threads)} saved for the next start (a start option wins)` : number(e.threads_in_use)]);
    used.push(["Speculative decoding", draftingText(c.speculative_decoding, e.speculative_decoding_in_use)]);
  } else {
    savedOnly.push(["Threads", number(c.threads)], ["Speculative decoding", onOff(c.speculative_decoding)]);
  }
  used.push(["Answer length", `${number(c.default_max_tokens)} tokens, when a request gives none`]);
  used.push(["Temperature", `${number(c.default_temperature)}, when a request gives none`]);
  // A row moves to `used` by itself once the runtime takes its name off the list.
  const rest: [string, string, string][] = [
    ["compute_backend", "Compute", c.compute_backend],
    ["context_tokens", "Context", `${number(c.context_tokens)} tokens`],
    ["batch_size", "Batch size", number(c.batch_size)],
    ["kv_cache_dtype", "KV cache", c.kv_cache_dtype],
    ["ram_budget_mb", "Memory budget", `${number(c.ram_budget_mb)} MiB`],
    ["zero_skipping_enabled", "Skip zero weights", onOff(c.zero_skipping_enabled)],
  ];
  for (const [key, label, value] of rest) (!e || e.saved_not_used_yet.includes(key) ? savedOnly : used).push([label, value]);
  return { used, savedOnly };
}
