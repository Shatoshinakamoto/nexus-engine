/**
 * File: claude-ui/src/lib/publishPreview.ts
 * Purpose: pure helpers of the Runtime → Shared skills tab (CAP-215, publish-preview diff inspector,
 *          docs/features/knowledge-mesh.md): encode a chosen `.nxskill` file for the bridge, check the runtime's
 *          preview and approval answers, and the typed digest confirmation.
 * Inputs: file bytes chosen by the person; JSON answers of `/v1/nexus/skills/preview` and `/v1/nexus/skills/approve`
 *         (untrusted until shape-checked here).
 * Security:
 *  - Size cap before encoding (MAX_CAPSULE_BYTES, CWE-400).
 *  - Answers are allow-listed by shape: 64-hex ids, a fixed set of line kinds, bounded text (CWE-20); anything else is
 *    treated as no answer. Line text has control characters replaced, as the CLI renderer does (CWE-150), and is
 *    rendered as React text only (CWE-79).
 *  - The approval needs the first CONFIRM_CHARS characters of the digest typed by the person, so a signature is
 *    only asked for after the exact preview was on screen (default deny; the runtime re-checks the digest).
 * Dependencies: none (standard library only).
 */

/** Largest capsule the desktop sends: as base64 with its envelope it stays under the 4 MiB that the runtime takes. */
export const MAX_CAPSULE_BYTES = 3_000_000;
/** Digest characters the person types to confirm. */
export const CONFIRM_CHARS = 12;
/** Longest line text kept for display. */
const MAX_TEXT = 65_536;
/** Most lines shown. */
export const MAX_LINES = 20_000;

const HEX64 = /^[0-9a-f]{64}$/;
const KINDS = new Set(["meta", "tag", "claim", "row", "cell", "scrub"]);
/** C0/C1 controls, line/paragraph separators and bidi overrides/isolates (written as escapes on purpose). */
const UNSAFE = new RegExp("[" + "\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029\\u202a-\\u202e\\u2066-\\u2069" + "]", "g");

/** One exported item, as the runtime lists it. */
export interface PreviewLine {
  kind: "meta" | "tag" | "claim" | "row" | "cell" | "scrub";
  text: string;
}

/** A checked preview. */
export interface Preview {
  capsule_id: string;
  digest: string;
  lines: PreviewLine[];
}

/** A checked approval (what `nexus-mesh` publish gates accept). */
export interface Approval {
  capsule_id: string;
  digest: string;
  approver: string;
  sig: string;
}

/** Replaces control characters (terminal / layout tricks) with "?" and caps the length. */
export function safeText(s: string): string {
  return s.slice(0, MAX_TEXT).replace(UNSAFE, "?");
}

/** Base64 of the bytes (chunked so large files do not overflow the argument limit). */
export function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

/** Checks a `/v1/nexus/skills/preview` answer; null when it does not have the documented shape. */
export function parsePreview(v: unknown): Preview | null {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (typeof o.capsule_id !== "string" || !HEX64.test(o.capsule_id) || typeof o.digest !== "string" || !HEX64.test(o.digest)) return null;
  if (!Array.isArray(o.lines) || o.lines.length > MAX_LINES) return null;
  const lines: PreviewLine[] = [];
  for (const l of o.lines) {
    if (l === null || typeof l !== "object") return null;
    const r = l as Record<string, unknown>;
    if (typeof r.kind !== "string" || !KINDS.has(r.kind) || typeof r.text !== "string") return null;
    lines.push({ kind: r.kind as PreviewLine["kind"], text: safeText(r.text) });
  }
  return { capsule_id: o.capsule_id, digest: o.digest, lines };
}

/** Checks a `/v1/nexus/skills/approve` answer for the preview on screen. */
export function parseApproval(v: unknown, p: Preview): Approval | null {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const a = o.approval !== null && typeof o.approval === "object" ? (o.approval as Record<string, unknown>) : o;
  if (a.capsule_id !== p.capsule_id || a.digest !== p.digest) return null;
  if (typeof a.approver !== "string" || !HEX64.test(a.approver) || typeof a.sig !== "string" || !/^[0-9a-f]{128}$/.test(a.sig)) return null;
  return { capsule_id: p.capsule_id, digest: p.digest, approver: a.approver, sig: a.sig };
}

/** True when the typed text is the digest's first CONFIRM_CHARS characters (case and spaces ignored). */
export function confirmMatches(typed: string, digest: string): boolean {
  return HEX64.test(digest) && typed.trim().toLowerCase() === digest.slice(0, CONFIRM_CHARS);
}

/** Count of lines per kind, in display order. */
export function kindCounts(lines: PreviewLine[]): Array<[string, number]> {
  const order = ["meta", "tag", "claim", "row", "cell", "scrub"];
  const m = new Map<string, number>();
  for (const l of lines) m.set(l.kind, (m.get(l.kind) ?? 0) + 1);
  return order.filter((k) => m.has(k)).map((k) => [k, m.get(k) as number]);
}

/** One namespace of the knowledge mesh, as the settings file of the mesh names it. */
export interface SkillSource {
  name: string;
  /** The file lets this computer make skills from it. */
  allowed: boolean;
}

/** What the mesh settings say about sharing; null when the answer has another shape. */
export interface MeshState {
  /** `missing`: no settings file. `off`: the file has `enabled = false`. */
  state: "missing" | "off" | "on";
  sources: SkillSource[];
}

const NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;
const TAG = /^[a-z0-9][a-z0-9_.+-]{0,31}$/;
/** Most tags the window sends. */
const MAX_TAGS = 32;

/** Checks a `/v1/nexus/mesh/config` answer. */
export function parseMesh(v: unknown): MeshState | null {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (o.configured !== true) return o.configured === false ? { state: "missing", sources: [] } : null;
  const sources: SkillSource[] = [];
  for (const n of Array.isArray(o.namespaces) ? o.namespaces.slice(0, 64) : []) {
    const r = (n ?? {}) as Record<string, unknown>;
    if (typeof r.name === "string" && NAME.test(r.name)) sources.push({ name: r.name, allowed: r.allow_export === true });
  }
  return { state: o.enabled === true ? "on" : "off", sources };
}

/** A skill to make. */
export interface SkillForm {
  source: string;
  name: string;
  version: string;
  tags: string;
  rows: boolean;
  claims: boolean;
}

/** The tags of the box, without empty and double ones. */
const tagList = (s: string): string[] => [...new Set(s.split(/[\s,]+/).filter(Boolean))];

/** What is wrong with the form in plain words; null when it can be sent. The runtime checks the same again (CWE-20). */
export function skillProblem(f: SkillForm): string | null {
  if (!f.source) return "Pick the shared knowledge to use.";
  if (!NAME.test(f.name)) return "The name needs small letters, digits and dashes, for example sql-helper.";
  if (!/^[!-~]{1,32}$/.test(f.version)) return "The version is a short text without spaces, for example 1.0.";
  const tags = tagList(f.tags);
  if (tags.length > MAX_TAGS) return `At most ${MAX_TAGS} tags.`;
  const bad = tags.find((t) => !TAG.test(t));
  if (bad) return `The tag "${safeText(bad).slice(0, 40)}" can only have small letters, digits and . _ + -`;
  if (!f.rows && !f.claims) return "Pick examples, facts or both.";
  return null;
}

/** The request for a checked form. */
export function skillBody(f: SkillForm): Record<string, unknown> {
  return { namespace: f.source, name: f.name, version: f.version, tags: tagList(f.tags), include_rows: f.rows, include_claims: f.claims };
}

/** The made capsule as base64; null when the answer has another shape or is larger than the window can preview. */
export function madeCapsule(v: unknown): string | null {
  const b = (v as { capsule_b64?: unknown } | null)?.capsule_b64;
  if (typeof b !== "string" || b.length === 0 || b.length > Math.ceil(MAX_CAPSULE_BYTES / 3) * 4) return null;
  return /^[A-Za-z0-9+/]+={0,2}$/.test(b) ? b : null;
}

/** The bytes of a base64 text. */
export function fromBase64(s: string): Uint8Array<ArrayBuffer> {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** What happened to a received skill, in a sentence; null when the answer has another shape. */
export function keptSkill(v: unknown): { used: boolean; text: string } | null {
  const d = (v as { verdict?: Record<string, unknown> } | null)?.verdict;
  if (!d || typeof d !== "object" || typeof d.capsule_id !== "string" || !HEX64.test(d.capsule_id) || typeof d.mounted !== "boolean") return null;
  if (d.mounted) return { used: true, text: "The skill passed its tests and is in use." };
  return { used: false, text: "The skill is stored but set aside. It is not used until its tests have been measured on this computer." };
}

/** The fixed codes of the mesh in plain words. */
const REASONS: Array<[RegExp, string]> = [
  [/mesh_disabled/, "Sharing in a team is turned off in nexus-mesh.toml."],
  [/config_missing/, "Sharing in a team is not set up on this computer."],
  [/export_not_allowed/, "The settings do not let this computer make skills from this knowledge (allow_export)."],
  [/unknown_namespace/, "The settings of this computer do not have the knowledge group that this skill belongs to."],
  [/peer_not_allowed/, "The sender is not on the list of people whose skills this computer takes."],
  [/peer_low_trust|peer_quarantined/, "Earlier skills of this sender failed their tests, so new ones are refused."],
  [/revoked/, "The sender was taken off the team's list."],
  [/not_subscribed/, "The tags of this skill are not among those that this computer asked for."],
  [/dp_required|dp_budget/, "This knowledge may only leave the team with extra privacy noise. Use the nexus-mesh command for that."],
  [/capsule_too_large/, "The skill is too large."],
  [/capsule|frame|bad_base64|sig/, "This is not a complete skill file, or it was changed after it was signed."],
  [/scrub|raw_conversation|missing_receipt/, "Something in this knowledge may not leave the computer, so no file was made."],
];

/** A refusal in plain words; an unknown one stays as it is. */
export function meshRefusal(error: string): string {
  return REASONS.find(([re]) => re.test(error))?.[1] ?? safeText(error).slice(0, 300);
}

/** True when a skill has neither facts nor examples nor memory cells: sharing it would give nobody anything. */
export const isEmptySkill = (p: Preview): boolean => !p.lines.some((l) => l.kind === "claim" || l.kind === "row" || l.kind === "cell");
