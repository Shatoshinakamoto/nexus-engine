/**
 * File: claude-ui/src/lib/publishPreview.ts
 * Purpose: pure helpers of the Runtime → Publish preview tab (CAP-215, publish-preview diff inspector,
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

/** Largest capsule the desktop sends for a preview (the runtime's own cap is larger). */
export const MAX_CAPSULE_BYTES = 8 * 1024 * 1024;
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
