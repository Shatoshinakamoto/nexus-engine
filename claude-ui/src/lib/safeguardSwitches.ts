/**
 * File: claude-ui/src/lib/safeguardSwitches.ts
 * Purpose: Says for each switch on Runtime › Safeguards whether the runtime acts on it, so the page never shows a
 *          stored rule as a protection that is working.
 * Inputs: the entries of `GET /v1/nexus/safeguards` (field `enforcement`, set by the runtime's own code in
 *         crates/nexus-runtime/src/fourth_mode_safeguards.rs).
 * Outputs: the badge and the sentences the page shows; no side effects.
 * Trust boundary: the runtime's answer is untrusted text to this page; only the three known words are accepted and
 *         anything else counts as "not stated".
 * Security controls: a control without an effect is labelled as such (CWE-1059, NIST SA-5); unknown values never
 *         read as protection (CWE-636, fail closed).
 * Dependencies: none.
 */

/** Id of the switch that keeps the runtime's Offline Mode on (`STRICT_OFFLINE_ID` in the runtime). */
export const STRICT_OFFLINE_SWITCH = "offline_airgap_lockdown";

/** `not_stated`: an older runtime that does not send the field yet. */
export type Enforcement = "enforced" | "recorded_only" | "built_in" | "not_stated";

export interface SwitchLike {
  enabled: boolean;
  enforcement?: unknown;
}

/** What the runtime does with this switch; anything but the three known words is `not_stated`. */
export function enforcementOf(s: { enforcement?: unknown }): Enforcement {
  return s.enforcement === "enforced" || s.enforcement === "recorded_only" || s.enforcement === "built_in" ? s.enforcement : "not_stated";
}

/** The badge next to a switch that is not an active protection, or null for one that is. */
export function enforcementBadge(s: { enforcement?: unknown }): string | null {
  const e = enforcementOf(s);
  if (e === "recorded_only") return "Recorded only";
  if (e === "not_stated") return "Effect not stated";
  return null;
}

/**
 * One sentence for the head of the page: how many working switches are on, and how many rules are only stored.
 * Built-in protections are not counted, because they have no switch.
 */
export function safeguardSummary(list: readonly SwitchLike[]): string {
  const of = (e: Enforcement) => list.filter((s) => enforcementOf(s) === e);
  const working = of("enforced");
  const recorded = of("recorded_only").length;
  const unknown = of("not_stated").length;
  const parts: string[] = [];
  if (working.length > 0) parts.push(`${working.filter((s) => s.enabled).length} of ${working.length} switches that the runtime acts on are on.`);
  if (recorded > 0) parts.push(`${recorded} ${recorded === 1 ? "rule is" : "rules are"} recorded only and ${recorded === 1 ? "blocks" : "block"} nothing by ${recorded === 1 ? "itself" : "themselves"}.`);
  if (unknown > 0) parts.push(`This runtime does not say whether it acts on ${unknown} ${unknown === 1 ? "switch" : "switches"}; update it to see.`);
  return parts.join(" ");
}

/** The message after a switch was changed. */
export function switchedMessage(title: string, enabled: boolean, s: { enforcement?: unknown }): string {
  const position = enabled ? "on" : "off";
  return enforcementOf(s) === "recorded_only" ? `${title}: saved as ${position}. The runtime only records this rule.` : `${title} turned ${position}`;
}
