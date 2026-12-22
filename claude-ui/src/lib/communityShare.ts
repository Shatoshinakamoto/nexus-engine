/**
 * File: claude-ui/src/lib/communityShare.ts
 * Purpose: pure helpers for the desktop Community card (community sharing hub plan row CSH-10,
 *          docs/features/community-sharing-hub.md): shape-check the runtime's `/v1/nexus/swarm/share/status`
 *          answer, check a package folder name before seeding, and summarise a pasted signed manifest so the
 *          person sees what they are about to fetch (kind, name, version, licence, files, size, labels, signer).
 * Inputs: runtime answers (local, still shape-checked) and manifest text pasted by the person (UNTRUSTED).
 * Outputs: plain objects for React to render as text.
 * Security:
 *  - The manifest summary is only a preview: the runtime verifies the signature and every block before anything is
 *    installed (CWE-345). Here the text is size-capped (256 KiB, CWE-400), parsed with JSON.parse only (no eval,
 *    CWE-95), and every shown string passes cleanText (control and direction-override characters removed, CWE-150).
 *  - Folder names follow the runtime's allow-list (CWE-20, CWE-22).
 * Dependencies: ./sharePreview (cleanText, formatBytes).
 */

import { cleanText, parseListing, parsePreview, type Listing } from "./sharePreview";

/** Largest manifest text accepted (nexus-share MAX_MANIFEST). */
export const MAX_MANIFEST_CHARS = 256 * 1024;

/** The status route's answer, checked. */
export interface ShareStatus {
  running: boolean;
  storeBytes: number;
  storeCap: number;
  packages: string[];
  installed: string[];
  last: { state: string; manifestCid: string | null; error: string | null } | null;
}

/** True for a plain package folder name (same rule as the runtime). */
export function plainName(n: string): boolean {
  return /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$/.test(n);
}

/** What is wrong with a seed name, or null. */
export function seedProblem(n: string): string | null {
  if (!n.trim()) return "Pick a package folder.";
  if (!plainName(n)) return "Use a plain folder name from the packages folder (letters, digits, '.', '_' and '-').";
  return null;
}

function names(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.filter((x): x is string => typeof x === "string" && plainName(x)).slice(0, 1000);
}

function num(v: unknown): number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : 0;
}

/** Checks the status answer; null when it is not an object. */
export function parseShareStatus(v: unknown): ShareStatus | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  let last: ShareStatus["last"] = null;
  if (o.last && typeof o.last === "object") {
    const l = o.last as Record<string, unknown>;
    const result = l.result && typeof l.result === "object" ? (l.result as Record<string, unknown>) : null;
    const cid = typeof l.manifest_cid === "string" ? l.manifest_cid : typeof result?.manifest_cid === "string" ? result.manifest_cid : null;
    last = {
      state: cleanText(l.state, 20) ?? "unknown",
      manifestCid: cid ? cleanText(cid, 120) : null,
      error: typeof l.error === "string" ? cleanText(l.error, 300) : null,
    };
  }
  return {
    running: o.running === true,
    storeBytes: num(o.store_bytes),
    storeCap: num(o.store_cap),
    packages: names(o.packages),
    installed: names(o.installed),
    last,
  };
}

/** A pasted manifest, summarised for the person. */
export interface ManifestSummary {
  kind: string;
  name: string;
  version: string;
  title: string;
  summary: string;
  licence: string;
  files: number;
  bytes: number;
  containsScripts: boolean;
  mature: boolean;
  pointerOnly: boolean;
  signed: boolean;
  hybrid: boolean;
  signer: string | null;
}

/** Summarises manifest text, or says why it cannot be read. Never a verification: the runtime verifies. */
export function manifestSummary(text: string): { ok: true; summary: ManifestSummary } | { ok: false; error: string } {
  if (text.length > MAX_MANIFEST_CHARS) return { ok: false, error: "The manifest is larger than 256 KiB." };
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return { ok: false, error: "This is not a manifest (not JSON)." };
  }
  if (!v || typeof v !== "object" || Array.isArray(v)) return { ok: false, error: "This is not a manifest." };
  const o = v as Record<string, unknown>;
  if (o.format !== "nexus-share-v1") return { ok: false, error: "This is not a nexus-share-v1 manifest." };
  const files = Array.isArray(o.files) ? o.files : [];
  let bytes = 0;
  for (const f of files) {
    const b = f && typeof f === "object" ? (f as Record<string, unknown>).bytes : 0;
    bytes += num(b);
  }
  const labels = o.labels && typeof o.labels === "object" ? (o.labels as Record<string, unknown>) : {};
  const sig = o.sig && typeof o.sig === "object" ? (o.sig as Record<string, unknown>) : null;
  const key = sig && typeof sig.public_key === "string" && /^[0-9a-f]{64}$/.test(sig.public_key) ? sig.public_key : null;
  return {
    ok: true,
    summary: {
      kind: cleanText(o.kind, 32) ?? "?",
      name: cleanText(o.name, 64) ?? "?",
      version: cleanText(o.version, 20) ?? "?",
      title: cleanText(o.title, 120) ?? "",
      summary: cleanText(o.summary, 600) ?? "",
      licence: cleanText(o.licence, 64) ?? "",
      files: files.length,
      bytes,
      containsScripts: labels.contains_scripts === true,
      mature: labels.mature === true,
      pointerOnly: o.pointer_only === true,
      signed: key !== null,
      hybrid: !!sig && typeof sig.pq_signature === "string",
      signer: key,
    },
  };
}

/** Checks the search route's answer: listings that pass parseListing, at most 100. */
export function parseSearch(v: unknown): Listing[] {
  if (!v || typeof v !== "object") return [];
  const l = (v as Record<string, unknown>).listings;
  if (!Array.isArray(l)) return [];
  return l
    .slice(0, 100)
    .map(parseListing)
    .filter((x): x is Listing => x !== null);
}

/** Checks the manifest route's answer: the manifest text (capped) and its README preview. */
export function parseDetail(v: unknown): { manifest: string; readme: ReturnType<typeof parsePreview> } | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  if (typeof o.manifest !== "string" || o.manifest.length > MAX_MANIFEST_CHARS) return null;
  return { manifest: o.manifest, readme: parsePreview(o.preview) };
}
