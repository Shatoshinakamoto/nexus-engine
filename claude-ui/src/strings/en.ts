/**
 * File: claude-ui/src/strings/en.ts
 * Purpose: The desktop's string catalog (desktop redesign plan row `P36`, 2026-11-26). English only
 *          at first; every new user-visible string is added here and rendered through `t(key)`, so a
 *          future locale is a second file in this folder and no component text hunt. Numbers, sizes
 *          and dates keep going through `Intl` (`fmtBytes`, `fmtCompact`, `fmtRelative`).
 * Inputs: a key and optional `{placeholder}` values.
 * Outputs: the catalog string, or the key itself when it is missing (the build check
 *          `npm run check:i18n` fails on missing or unused keys before that can ship).
 * Security: strings are plain text and are rendered by React, which escapes them (CWE-79); no
 *          catalog entry may contain markup. Placeholders are substituted as text, never as HTML.
 * Dependencies: none.
 */

/**
 * The English catalog. Keys are `view.purpose.name`, snake-free, stable; a key may be retired only
 * together with the code that used it (the check script enforces that nothing is left unused).
 */
export const EN_STRINGS = {
  "shell.offlineIndicator": "Offline",
  "shell.offlineOff": "Offline Mode: OFF",
  "app.noTelemetry": "NEXUS Desktop sends no telemetry.",

  "models.helpClassify.unknownBadge": "Unknown",
  "models.helpClassify.action": "Help classify",
  "models.helpClassify.explainer":
    'The TagRecord found no task tags for this file — the machine could not tell what it is. A short note from you is stored only on this computer, shown with a "You said" badge, and never replaces a derived tag or marks the model Verified.',
  "models.helpClassify.noteLabel": "What is this model for?",
  "models.helpClassify.save": "Save local label",

  "settings.privacy.offlineTitle": "Runtime Offline Mode",
  "settings.privacy.offlineDescription":
    "One switch for the whole runtime: catalog search, pulls, update checks and connections are refused while it is on, and the status bar shows Offline. The shell enforces this, not just this page.",

  "models.assisted.title": "Assisted generation",
  "models.assisted.draftHeadBadge": "Draft head",
  "models.assisted.draftHeadExplainer":
    "This file looks like a Medusa-style draft head: extra decoding heads that propose several tokens at once, verified by the runtime's lossless speculative path (N3). Pair it with the base model it was trained for when serving.",
  "models.assisted.ready":
    "Prompt-lookup drafting needs no companion at all: the runtime can propose tokens from repeated n-grams in the context (zero extra memory, offline, lossless). Preview it with POST /v1/nexus/speculative/preview.",
  "connections.joinHelper.title": "Join file helper",
  "connections.joinHelper.subtitle": "Paste a .p2pjoin file a gateway gave you; the app reads it locally.",
  "connections.joinHelper.inputLabel": "Contents of the .p2pjoin file",
  "connections.joinHelper.valid": "Valid join file",
  "connections.joinHelper.invalid": "Not a usable join file",
  "connections.joinHelper.expiry": "Valid until",
  "connections.joinHelper.caPinned": "TLS certificate pin present",
  "connections.joinHelper.caMissing": "No TLS certificate pin (check the address yourself)",
  "connections.joinHelper.tokenShape": "Enrollment token:",
  "connections.joinHelper.whereToPut":
    "Give this file to the node the way your gateway says (usually saved as .p2pjoin in the node's config folder). This app never sends it anywhere and never shows the enrollment token.",
} as const;

export type StringKey = keyof typeof EN_STRINGS;

/** Substitutes `{name}` placeholders with plain text values. */
function interpolate(template: string, vars?: Record<string, string | number>): string {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) =>
    Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : match,
  );
}

/**
 * Looks up `key` in the catalog. A missing key renders as the key itself so a mistake is visible
 * on screen instead of silently blank, and `npm run check:i18n` fails the build for it.
 */
export function t(key: string, vars?: Record<string, string | number>): string {
  const value = (EN_STRINGS as Readonly<Record<string, string>>)[key];
  if (value === undefined) return key;
  return interpolate(value, vars);
}
