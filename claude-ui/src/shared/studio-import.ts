/**
 * File: claude-ui/src/shared/studio-import.ts
 * Purpose: Turns settings kept elsewhere into this app's settings for the first-run wizard (plan sections 5.5 and
 *          5.6): NEXUS Studio's `~/.nexus-studio/studio-settings.json` (read once, never written back) and the other
 *          NEXUS Desktop variant's `claude-desktop.json`. Every key of the source becomes one preview line: imported,
 *          offered, skipped (with the reason) or not imported (with the reason). The shells read the file and check
 *          the paths it names; the mapping itself is these pure functions, mirrored in claude-rust
 *          `core/src/studio_import.rs` and checked by the parity fixtures.
 * Inputs: the source file's text (untrusted), the settings it is applied to, and the shell's checks of the paths
 *         named in it.
 * Outputs: the resulting settings (validated again) and the preview lines.
 * Security:
 *  - Allow-list mapping: only the keys in STUDIO_KEYS are read, each with its own type and range check; unknown keys
 *    are counted, never copied, and keys are looked up as own properties only (CWE-20, CWE-915, CWE-1321).
 *  - Security-relevant Studio switches (`allowWriteTools`, `fsRoot`, `mockTools`) are never imported: the person
 *    turns the equivalent on in this app on purpose (plan section 5.6; CWE-1188 insecure default initialization).
 *  - Ports are taken only from loopback http:// addresses, so an imported address cannot point a service at another
 *    computer (CWE-918, NIST SC-7).
 *  - Out-of-range values are reported, never clamped or guessed (CWE-20).
 *  - The engine state file is only offered, never set, and only when the shell found it to be a SQLite database of
 *    the person's that others cannot change; the wizard's final save confirms it in a native dialog (plan 5.6).
 *  - Size cap before parsing (128 KiB, CWE-400); the result passes validateConfig before it is returned.
 * Dependencies: ../bridge/types, ./config (defaults, validator, tuning ranges), ./config-diff, ./setup.
 */

import type { DesktopConfig, ImportItem, ProxyTuning } from "../bridge/types";
import { checkEngineStatePath, parseConfigJson, TUNING_FIELDS, validateConfig, type TuningField } from "./config";
import { configChanges } from "./config-diff";
import { checkFolder, isHiddenOrControl } from "./setup";

/** Largest Studio settings file read (bytes of UTF-8). */
export const MAX_STUDIO_SETTINGS_BYTES = 128 * 1024;

export type ImportResult =
  | { ok: true; config: DesktopConfig; items: ImportItem[]; engineState: string | null }
  | { ok: false; error: string };

/** What the shell found out about the paths in a Studio file (see studioPaths). */
export interface StudioFacts {
  /** True when `modelsDir` exists and is a folder. */
  modelsDirIsFolder: boolean;
  /** Null when `dbPath` can be used as engine state; otherwise the plain-English reason it cannot. */
  dbPathProblem: string | null;
}

type StudioRule =
  | { key: string; kind: "port"; service: "proxy" | "runtime" | "ollama" }
  | { key: string; kind: "modelsDir" }
  | { key: string; kind: "dbPath" }
  | { key: string; kind: "tuning"; tuning: keyof ProxyTuning }
  | { key: string; kind: "mockOllama" }
  | { key: string; kind: "theme" }
  | { key: string; kind: "compactMode" }
  | { key: string; kind: "never"; reason: string };

const SECURITY = "Not imported: security-relevant. Turn the equivalent on in this app on purpose (Tools › Gateway).";
const NO_EQUIVALENT = "Not imported: there is no equivalent in this app.";
const RUNTIME = "Not imported: a runtime engine setting (Experimental). Set it in Runtime on purpose.";

/** Every key of Studio's `DesktopSettings` (deprecated/nexus-desktop/src/types.ts), in its order, with its rule. */
export const STUDIO_KEYS: readonly StudioRule[] = [
  { key: "proxyUrl", kind: "port", service: "proxy" },
  { key: "runtimeUrl", kind: "port", service: "runtime" },
  { key: "ollamaUrl", kind: "port", service: "ollama" },
  { key: "modelsDir", kind: "modelsDir" },
  { key: "dbPath", kind: "dbPath" },
  { key: "ramBudgetMb", kind: "never", reason: NO_EQUIVALENT },
  { key: "tokenBudget", kind: "tuning", tuning: "token_budget" },
  { key: "airlockThreshold", kind: "tuning", tuning: "airlock_threshold" },
  { key: "topKTools", kind: "tuning", tuning: "top_k_tools" },
  { key: "mockOllama", kind: "mockOllama" },
  { key: "mockTools", kind: "never", reason: SECURITY },
  { key: "fsRoot", kind: "never", reason: SECURITY },
  { key: "allowWriteTools", kind: "never", reason: SECURITY },
  { key: "telemetryPollMs", kind: "never", reason: NO_EQUIVALENT },
  { key: "theme", kind: "theme" },
  { key: "accentColor", kind: "never", reason: NO_EQUIVALENT },
  { key: "uiScale", kind: "never", reason: NO_EQUIVALENT },
  { key: "compactMode", kind: "compactMode" },
  { key: "uiMode", kind: "never", reason: NO_EQUIVALENT },
  { key: "layoutConfig", kind: "never", reason: NO_EQUIVALENT },
  { key: "activePreset", kind: "never", reason: NO_EQUIVALENT },
  { key: "activeModelMode", kind: "never", reason: "Not imported: model modes other than the standard proxy are Experimental. Choose one in Settings › Engine tuning on purpose." },
  { key: "activeQualityTier", kind: "never", reason: "Not imported: a preset. The budgets and thresholds it stands for are imported one by one instead." },
  { key: "workingMemoryMaxWords", kind: "tuning", tuning: "working_memory_max_words" },
  { key: "episodicRecallBudgetTokens", kind: "tuning", tuning: "episodic_recall_budget_tokens" },
  { key: "systemInstructionsOverride", kind: "tuning", tuning: "system_instructions_override" },
  { key: "semanticCacheEnabled", kind: "tuning", tuning: "semantic_cache_enabled" },
  { key: "semanticCacheThreshold", kind: "tuning", tuning: "semantic_cache_threshold" },
  { key: "readonlyCacheTtlMs", kind: "tuning", tuning: "readonly_cache_ttl_ms" },
  { key: "failureLoopGuard", kind: "tuning", tuning: "failure_loop_guard" },
  { key: "strictSchemaValidation", kind: "tuning", tuning: "strict_schema_validation" },
  { key: "requireFactProvenance", kind: "tuning", tuning: "require_fact_provenance" },
  { key: "visionDedupEnabled", kind: "tuning", tuning: "vision_dedup_enabled" },
  ...[
    "computeBackend",
    "kvCacheDtype",
    "numThreads",
    "contextTokens",
    "batchSize",
    "gpuOffloadPct",
    "lookaheadHorizonK",
    "defaultTemp",
    "defaultTopK",
    "defaultTopP",
    "defaultMaxTokens",
    "defaultRepetitionPenalty",
    "speculativeDecoding",
    "zeroSkippingEnabled",
    "modelSizeBHint",
    "defaultQuantPolicy",
    "defaultGroupSize",
    "fourthModeSliceB",
    "fourthModeConcurrencyM",
    "fourthModeCoreTrunkB",
    "fourthModeQuorumMode",
    "fourthModeSweepPolicy",
  ].map((key): StudioRule => ({ key, kind: "never", reason: RUNTIME })),
  { key: "updatedAt", kind: "never", reason: NO_EQUIVALENT },
];

const SERVICE_LABEL = { proxy: "Proxy", runtime: "Runtime", gateway: "MCP Gateway", ollama: "Ollama" } as const;
/** Studio themes and the nearest theme of this app (plan section 5.6: light stays light, the others are dark). */
const THEMES: Readonly<Record<string, "light" | "dark">> = { light: "light", dark: "dark", midnight: "dark", emerald: "dark", nord: "dark", contrast: "dark" };
/** A loopback http:// origin as Studio stores it (`URL.origin`), compared after ASCII lower-casing. */
const LOOPBACK_URL = /^http:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?\/?$/;

function own(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

/** ASCII-only lower case: no other script's letter can turn into one of ours (CWE-178, CWE-180). */
function asciiLower(text: string): string {
  return text.replace(/[A-Z]+/g, (m) => m.toLowerCase());
}

/**
 * Parses a Studio settings file.
 * @param text the file's contents (untrusted).
 * @returns the JSON object, or a plain-English reason.
 * Security: the byte cap runs before JSON.parse (CWE-400).
 */
export function parseStudioJson(text: string): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } {
  if (new TextEncoder().encode(text).length > MAX_STUDIO_SETTINGS_BYTES) return { ok: false, error: "NEXUS Studio's settings file is larger than 128 KiB." };
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, error: "NEXUS Studio's settings file is not valid JSON." };
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) return { ok: false, error: "NEXUS Studio's settings file does not hold a JSON object." };
  return { ok: true, value: value as Record<string, unknown> };
}

/**
 * The two paths in a Studio file that the shell must check before mapping: the models folder and the engine state
 * file, each only when it is well formed (absolute, no `..`, no hidden characters).
 * @param raw the parsed Studio object.
 * @param windows true on Windows (drive-letter folders).
 */
export function studioPaths(raw: Record<string, unknown>, windows: boolean): { modelsDir: string | null; dbPath: string | null } {
  const folder = own(raw, "modelsDir") ? checkFolder(raw.modelsDir, windows) : null;
  const db = own(raw, "dbPath") && typeof raw.dbPath === "string" && raw.dbPath !== "" ? checkEngineStatePath(raw.dbPath) : null;
  return { modelsDir: folder && folder.ok ? folder.path : null, dbPath: db && db.ok ? db.path : null };
}

/** The port of a loopback http:// address, or why it cannot be used. */
function loopbackPort(value: unknown): number | string {
  if (typeof value !== "string" || value.length > 2048) return "Not an address.";
  const m = LOOPBACK_URL.exec(asciiLower(value.trim()));
  if (!m) return "Not a loopback http:// address (only 127.0.0.1, localhost or [::1] are taken).";
  if (m[1] === undefined) return "The address has no port.";
  const port = Number(m[1]);
  if (port < 1024 || port > 65535) return `Port ${port} is outside 1024-65535.`;
  return port;
}

/** One tuning value checked with the proxy's own range (TUNING_FIELDS), or why it cannot be used. */
function tuningValue(field: TuningField, value: unknown): { ok: true; value: unknown; text: string } | { ok: false; error: string } {
  if (field.kind === "int" || field.kind === "number") {
    const whole = field.kind === "int";
    if (typeof value !== "number" || !Number.isFinite(value) || (whole && !Number.isInteger(value))) return { ok: false, error: `${field.label}: not ${whole ? "a whole number" : "a number"}.` };
    if (value < field.min || value > field.max) return { ok: false, error: `${field.label}: ${String(value)} is outside the proxy's range ${field.min}-${field.max}.` };
    return { ok: true, value, text: `${field.label} ${String(value)}` };
  }
  if (field.kind === "bool") {
    if (typeof value !== "boolean") return { ok: false, error: `${field.label}: not true or false.` };
    return { ok: true, value, text: `${field.label} ${value ? "on" : "off"}` };
  }
  if (field.kind === "text") {
    if (value === null) return { ok: true, value: null, text: `${field.label} (none)` };
    if (typeof value !== "string") return { ok: false, error: `${field.label}: not text.` };
    if (value.length > field.max) return { ok: false, error: `${field.label}: longer than ${field.max} characters.` };
    for (const ch of value) {
      const cp = ch.codePointAt(0) ?? 0;
      // SECURITY: tab, line feed and carriage return may stay (instructions span lines); other controls and
      // invisible formatting characters are refused (CWE-117, CWE-451).
      if (isHiddenOrControl(cp) && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) return { ok: false, error: `${field.label}: contains control or invisible characters.` };
    }
    const trimmed = value.trim();
    return trimmed.length === 0 ? { ok: true, value: null, text: `${field.label} (none)` } : { ok: true, value, text: `${field.label} (${value.length} characters)` };
  }
  return { ok: false, error: `${field.label}: not imported.` };
}

/**
 * Maps a Studio settings object onto `base`.
 * @param raw the parsed Studio object (parseStudioJson).
 * @param base the settings the import is applied to (the saved settings when the wizard opens).
 * @param facts the shell's checks of the paths returned by studioPaths.
 * @param windows true on Windows.
 * @returns the new settings, one preview line per Studio key present, and the engine state file on offer.
 */
export function mapStudioSettings(raw: Record<string, unknown>, base: DesktopConfig, facts: StudioFacts, windows: boolean): ImportResult {
  const next: DesktopConfig = structuredClone(base);
  const items: ImportItem[] = [];
  const paths = studioPaths(raw, windows);
  let engineState: string | null = null;
  const tuning: Record<string, unknown> = { ...next.tuning };

  for (const rule of STUDIO_KEYS) {
    if (!own(raw, rule.key)) continue;
    const value = raw[rule.key];
    const imported = (detail: string) => items.push({ key: rule.key, status: "imported", detail });
    const skipped = (detail: string) => items.push({ key: rule.key, status: "skipped", detail });
    switch (rule.kind) {
      case "port": {
        const port = loopbackPort(value);
        if (typeof port === "string") {
          skipped(port);
          break;
        }
        const current = rule.service === "ollama" ? next.services.ollama.port : next.services[rule.service].port;
        const others: [keyof typeof SERVICE_LABEL, number][] = [
          ["proxy", next.services.proxy.port],
          ["runtime", next.services.runtime.port],
          ["gateway", next.services.gateway.port],
          ["ollama", next.services.ollama.port],
        ];
        const taken = others.find(([id, p]) => id !== rule.service && p === port);
        if (taken) {
          skipped(`Port ${port} is already used by the ${SERVICE_LABEL[taken[0]]} in this app.`);
          break;
        }
        if (rule.service === "ollama") next.services.ollama.port = port;
        else next.services[rule.service].port = port;
        imported(`${SERVICE_LABEL[rule.service]} port ${port}${current === port ? " (no change)" : ""}`);
        break;
      }
      case "modelsDir": {
        if (paths.modelsDir === null) skipped("Not an absolute folder path on this computer.");
        else if (!facts.modelsDirIsFolder) skipped("That folder does not exist on this computer.");
        else {
          next.modelRoots = [paths.modelsDir, ...next.modelRoots.filter((r) => r !== paths.modelsDir)].slice(0, 16);
          imported(`First model folder: ${paths.modelsDir}`);
        }
        break;
      }
      case "dbPath": {
        if (paths.dbPath === null) skipped("Not an absolute path to a .db, .sqlite or .sqlite3 file.");
        else if (facts.dbPathProblem !== null) skipped(facts.dbPathProblem);
        else {
          engineState = paths.dbPath;
          items.push({ key: rule.key, status: "offer", detail: `Keep using your existing engine state: ${paths.dbPath}` });
        }
        break;
      }
      case "tuning": {
        const field = TUNING_FIELDS.find((f) => f.key === rule.tuning);
        if (!field) {
          skipped("Not imported.");
          break;
        }
        const r = tuningValue(field, value);
        if (!r.ok) {
          skipped(r.error);
          break;
        }
        tuning[rule.tuning] = r.value;
        imported(`Engine tuning: ${r.text}`);
        break;
      }
      case "mockOllama": {
        if (typeof value !== "boolean") skipped("Not true or false.");
        else {
          next.mockUpstream = value;
          imported(`Offline demo replies ${value ? "on" : "off"}`);
        }
        break;
      }
      case "theme": {
        const name = typeof value === "string" && own(THEMES, value) ? value : null;
        if (name === null) skipped("Not a NEXUS Studio theme.");
        else {
          next.appearance.theme = THEMES[name];
          imported(`Theme: ${THEMES[name]}${name !== THEMES[name] ? ` (nearest to ${name})` : ""}`);
        }
        break;
      }
      case "compactMode": {
        if (typeof value !== "boolean") skipped("Not true or false.");
        else {
          next.appearance.density = value ? "compact" : "comfortable";
          imported(`Density: ${next.appearance.density}`);
        }
        break;
      }
      case "never":
        items.push({ key: rule.key, status: "not-imported", detail: rule.reason });
        break;
    }
  }
  const known = new Set(STUDIO_KEYS.map((r) => r.key));
  const unknown = Object.keys(raw).filter((k) => !known.has(k)).length;
  if (unknown > 0) items.push({ key: "other", status: "not-imported", detail: unknown === 1 ? "1 key this app does not know was left out." : `${unknown} keys this app does not know were left out.` });

  next.tuning = tuning as Partial<ProxyTuning>;
  // SECURITY: the result goes through the same validator as every save (defence in depth, CWE-20).
  const checked = validateConfig(next);
  if (!checked.ok) return { ok: false, error: `The imported settings are not valid: ${checked.error}` };
  return { ok: true, config: checked.config, items, engineState };
}

/** What never comes over from the other NEXUS Desktop variant, and why. */
export const OTHER_VARIANT_LEFT_OUT: readonly ImportItem[] = [
  { key: "keys", status: "not-imported", detail: "Keys in the keychain: add them again in Settings › Keys. Each app has its own keychain entries." },
  { key: "history", status: "not-imported", detail: "Chat history, saved workflows and prompts: they are encrypted with the other app's own key." },
  { key: "activity", status: "not-imported", detail: "The activity log: each app keeps its own." },
];

/**
 * Maps the other variant's `claude-desktop.json` onto `base`.
 * @param text the file's contents (untrusted; at most 64 KiB, the config cap).
 * @param base the settings the import is applied to; its `setupDone` is kept.
 * @param enginePathProblem the shell's check of the file's `engineStatePath` (null when usable or not set).
 * @returns the other variant's settings with one preview line per change, plus what is left out.
 */
export function mapOtherVariant(text: string, base: DesktopConfig, enginePathProblem: string | null): ImportResult {
  const parsed = parseConfigJson(text);
  if (!parsed.ok) return { ok: false, error: `The other app's settings could not be read: ${parsed.error}` };
  const next: DesktopConfig = { ...parsed.config, setupDone: base.setupDone };
  const items: ImportItem[] = [];
  if (next.engineStatePath !== null && enginePathProblem !== null) {
    items.push({ key: "engineStatePath", status: "skipped", detail: enginePathProblem });
    next.engineStatePath = null;
  }
  for (const change of configChanges(base, next)) items.push({ key: change.path, status: "imported", detail: change.label });
  items.push(...OTHER_VARIANT_LEFT_OUT);
  return { ok: true, config: next, items, engineState: null };
}
