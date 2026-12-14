/**
 * File: claude-ui/src/lib/mediaRules.ts
 * Purpose: Types and pure helpers for the media safety rules card (Runtime > Safeguards > "Media safety rules").
 *          The card reads `GET /v1/nexus/media/safeguards` and switches rules through
 *          `POST /v1/nexus/media/safeguards/toggle` (nexus-runtime `media_safeguards.rs`, `unx_routes.rs`).
 * Inputs: the runtime's JSON answer (untrusted until parsed here). Outputs: typed rows and the hover-hint text.
 * Security:
 *   - The runtime answer is parsed with an allow-list of fields and bounded lengths before React renders it, so an
 *     odd or hostile answer cannot inject markup (React escapes text; we also cap sizes, CWE-400) or claim a rule is
 *     unlocked when the runtime says it is locked (the lock flag is taken from the rule AND the state, either one locks).
 *   - The hover hint for the child-safety broad screen says why it can be switched off and that the always-on core
 *     cannot (owner request 2026-12-13): the text is fixed here, never built from runtime data.
 * Dependencies: none.
 */

/** One declared media rule, as `GET /v1/nexus/media/safeguards` lists it under `rules`. */
export interface MediaRule {
  id: string;
  kind: string;
  locked: boolean;
  default_enabled: boolean;
  summary: string;
  source: string;
  /** Shown before a rule is switched off; empty when there is nothing to warn about. */
  switch_off_warning: string;
}

/** One rule's live state, as listed under `states`. */
export interface MediaRuleState {
  id: string;
  locked: boolean;
  enabled: boolean;
}

/** The parsed contract. */
export interface MediaSafeguards {
  rules: MediaRule[];
  states: MediaRuleState[];
  lockedCoreIntact: boolean;
}

/** The answer of `POST /v1/nexus/media/safeguards/toggle`. */
export interface MediaToggleAnswer {
  ok: boolean;
  locked_core_intact?: boolean;
  warning?: string | null;
  refused?: string;
}

/** A row the card renders: the rule plus its live switch state. */
export interface MediaRuleRow {
  rule: MediaRule;
  enabled: boolean;
  /** True when either the rule or its state says locked: the card never offers a switch for it. */
  locked: boolean;
}

/** The locked child-safety core (the narrow, high-precision check). */
export const CHILD_CORE_ID = "ms-child-safety-block";
/** The switchable child-safety broad screen (owner request 2026-12-13). */
export const BROAD_SCREEN_ID = "ms-child-safety-broad-screen";

/** Same rule-id pattern the bridge validates (`shared/endpoints.ts`, `claude-rust/core/src/endpoints.rs`). */
const RULE_ID = /^ms-[a-z0-9-]{1,60}$/;
const MAX_RULES = 64;
const MAX_TEXT = 2_000;

/** Returns `v` as a string capped to `max` characters, or "" when it is not a string. */
function text(v: unknown, max = MAX_TEXT): string {
  return typeof v === "string" ? v.slice(0, max) : "";
}

/**
 * Parses the runtime's `GET /v1/nexus/media/safeguards` answer.
 *
 * @param v - the JSON value from the bridge (untrusted).
 * @returns the parsed contract, or `null` when the answer does not have the expected shape.
 * Security: allow-listed fields only, ids checked against {@link RULE_ID}, at most {@link MAX_RULES} rules, text capped
 * (CWE-20, CWE-400). Unknown or malformed entries are dropped, never guessed.
 */
export function parseMediaSafeguards(v: unknown): MediaSafeguards | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  if (!Array.isArray(o.rules) || !Array.isArray(o.states)) return null;
  const rules: MediaRule[] = [];
  for (const r of o.rules.slice(0, MAX_RULES)) {
    if (!r || typeof r !== "object") continue;
    const x = r as Record<string, unknown>;
    const id = text(x.id, 64);
    if (!RULE_ID.test(id)) continue;
    rules.push({
      id,
      kind: text(x.kind, 40),
      // SECURITY: anything but an explicit `false` counts as locked, so a malformed answer can only hide a switch.
      locked: x.locked !== false,
      default_enabled: x.default_enabled === true,
      summary: text(x.summary),
      source: text(x.source),
      switch_off_warning: text(x.switch_off_warning),
    });
  }
  const states: MediaRuleState[] = [];
  for (const s of o.states.slice(0, MAX_RULES)) {
    if (!s || typeof s !== "object") continue;
    const x = s as Record<string, unknown>;
    const id = text(x.id, 64);
    if (!RULE_ID.test(id)) continue;
    states.push({ id, locked: x.locked !== false, enabled: x.enabled === true });
  }
  const core = o.locked_core && typeof o.locked_core === "object" ? (o.locked_core as Record<string, unknown>) : {};
  return { rules, states, lockedCoreIntact: core.intact === true };
}

/**
 * Joins rules with their live states, in the runtime's rule order.
 *
 * @param m - the parsed contract.
 * @returns one row per rule; a rule with no state shows as off.
 */
export function mediaRuleRows(m: MediaSafeguards): MediaRuleRow[] {
  return m.rules.map((rule) => {
    const st = m.states.find((s) => s.id === rule.id);
    return { rule, enabled: st?.enabled ?? false, locked: rule.locked || (st?.locked ?? false) };
  });
}

/** Short, readable title for a rule id (the runtime sends ids and summaries, not titles). */
export function mediaRuleTitle(id: string): string {
  switch (id) {
    case CHILD_CORE_ID:
      return "Child safety: core block";
    case BROAD_SCREEN_ID:
      return "Child safety: broad screen";
    case "ms-voice-cloning-consent":
      return "Voice cloning needs consent";
    case "ms-face-identity-consent":
      return "Real faces need consent";
    case "ms-synthetic-provenance-mark":
      return "Mark generated media";
    case "ms-intimate-content-block":
      return "Block intimate media of real people";
    case "ms-bounded-decoders-only":
      return "Bounded decoders only";
    case "ms-output-checks-before-return":
      return "Check outputs before return";
    case "ms-dataset-privacy-warning":
      return "Dataset privacy warning";
    case "ms-training-consent-hook":
      return "Consent ids in production records";
    default:
      return id.replace(/^ms-/, "").replace(/-/g, " ");
  }
}

/** Hover hint for the locked child-safety core. */
export const CORE_HINT =
  "Locked: this rule cannot be switched off. It is the narrow, high-precision check (a clear word for a minor together with a clear sexual word in the same sentence). Sexual content involving minors is illegal everywhere, so this core stays on in every setting and every preset.";

/** Hover hint for the switchable broad screen: why it is not hard-locked (owner request 2026-12-13). */
export const BROAD_SCREEN_HINT =
  "Why can this be switched off? The broad screen is a wide word list with loose word stems that matches across a whole document. It still flags ordinary text, for example a coding prompt that uses the words \"explicit\" and \"kind\", so it is not yet fully reliable and is not hard-locked. Switching it off does not switch child-safety protection off: the locked core still refuses a clear minor word with a clear sexual word in the same sentence, and the safety model layers still check.";

/** Hover hint for any other locked rule. */
export const LOCKED_HINT = "Locked: the runtime refuses to switch this rule off, by a switch or by a preset.";

/** Hover hint for every other switchable rule. */
export const SWITCHABLE_HINT =
  "NEXUS ships this rule on as a safe default (decision D10). You can switch it off; NEXUS shows what switching it off risks first and writes the change to the activity log.";

/**
 * The hover-hint text for a row.
 *
 * @param row - the row.
 * @returns fixed text (never built from runtime data).
 */
export function mediaRuleHint(row: MediaRuleRow): string {
  if (row.rule.id === CHILD_CORE_ID) return CORE_HINT;
  if (row.locked) return LOCKED_HINT;
  if (row.rule.id === BROAD_SCREEN_ID) return BROAD_SCREEN_HINT;
  return SWITCHABLE_HINT;
}
