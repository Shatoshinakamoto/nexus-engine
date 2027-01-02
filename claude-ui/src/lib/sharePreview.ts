/**
 * File: claude-ui/src/lib/sharePreview.ts
 * Purpose: pure helpers for the community sharing hub preview card (plan row CSH-9,
 *          docs/features/community-sharing-hub.md): check a listing and a preview answer from the runtime or the
 *          `nexus-share` CLI, turn fit grades into plain labels, and prepare README text for the safe renderer.
 * Inputs: JSON listings (`nexus-share search`), previews (`nexus-share preview`) and fit answers (`nexus-share fit`);
 *         all UNTRUSTED (they describe other people's packages) until shape-checked here.
 * Outputs: typed, bounded objects or null; never HTML.
 * Security:
 *  - Shape allow-lists: fixed kinds and grades, CID / hex patterns, bounded text and lists (CWE-20); anything else is
 *    treated as no answer.
 *  - Text has control, line-separator and bidi-override characters removed (CWE-150, Trojan Source CWE-1007-like
 *    spoofing in titles) and is rendered as React text only (CWE-79).
 *  - README text is capped at MAX_README_CHARS (CWE-400). Markdown images are turned into plain links, so no remote
 *    image is ever loaded (plan decision CSH-D10: remote images off; privacy, NIST SC-7). Code blocks from shared
 *    packages are never given a Run button.
 * Dependencies: none (standard library only).
 */

/** README characters shown (the runtime caps the file at 256 KiB). */
export const MAX_README_CHARS = 262_144;
const MAX_TEXT = 500;
const MAX_LIST = 16;

/** Item kinds of `nexus-share-v1` (crates/nexus-share/src/kinds.rs). */
export const SHARE_KINDS = [
  "quorum", "lora", "skill", "router", "settings", "mcp", "prompt", "runtime",
  "embodied-pack", "nxdb-pack", "model", "workflow", "dataset", "collection",
] as const;
export type ShareKind = (typeof SHARE_KINDS)[number];

/** Fit grades, best first (crates/nexus-share/src/fit.rs). */
export const GRADES = [
  "exact", "same_weights", "compatible_variant", "reported_working", "same_family_untested", "unknown", "incompatible",
] as const;
export type Grade = (typeof GRADES)[number];

const CID = /^b[a-z2-7]{20,120}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const VERSION = /^\d{1,6}\.\d{1,6}\.\d{1,6}$/;
const UNSAFE = new RegExp("[" + "\\u0000-\\u0008\\u000b-\\u001f\\u007f-\\u009f\\u2028\\u2029\\u202a-\\u202e\\u2066-\\u2069" + "]", "g");

/** One listing, as `nexus-share search` prints it. */
export interface Listing {
  cid: string;
  publisher: string;
  pq: boolean;
  name: string;
  version: string;
  kind: ShareKind;
  title: string;
  summary: string;
  licence: string;
  bytes: number;
  family: string | null;
  mature: boolean;
  containsScripts: boolean;
  pointerOnly: boolean;
  createdAt: string;
  categories: string[];
  tags: string[];
  /** Benchmark scores from the node's last loaded `nexus-bench export` (plan row NBS-26), or null. */
  scores: ListingScores | null;
  /** Replay votes from the hub's embodied commons, for embodied and NXDB packs only (ENW-21), or null. */
  commons: CommonsScore | null;
  /** Signed test records that the package's file list names (CSH-28); 0 when it has none. */
  proofs: number;
}

/**
 * How the weights of a listed model are stored, for example `Q4_K_M`, from the tag that nexus-share gives a model
 * package after reading its file (CSH-34); null for another kind or without the tag.
 */
export function quantOf(l: { kind: string; tags: string[] }): string | null {
  // SECURITY: the names of nexus-share `tensors.rs` only, so a publisher's own word such as `quant-best` is no quant
  // (CWE-345). Installing checks the tag against the file.
  const tag = l.kind === "model" ? l.tags.find((t) => /^quant-(b?f16|f32|i?q[1-8]-(0|1|k|k-[sml]|xxs|xs|s|m|nl)|tq[12]-0)$/.test(t)) : undefined;
  return tag ? tag.slice(6).toUpperCase().replaceAll("-", "_") : null;
}

/**
 * What a skill of an embodied or NXDB pack can do: the menu of nexus-embodb `skills.rs` `SKILL_INTENTS` as search tags,
 * each with its label (CSH-36).
 */
export const PACK_SKILLS = [
  { tag: "can-navigate", label: "Find the way in an app" }, { tag: "can-read", label: "Read from the screen" },
  { tag: "can-click", label: "Press buttons" }, { tag: "can-type-handle", label: "Fill in fields" },
  { tag: "can-select", label: "Choose from lists" }, { tag: "can-scroll", label: "Scroll" },
  { tag: "can-edit-document", label: "Edit a document" }, { tag: "can-create-file", label: "Create a file" },
  { tag: "can-move-file", label: "Move a file" }, { tag: "can-rename-file", label: "Rename a file" },
  { tag: "can-print", label: "Print" }, { tag: "can-capture", label: "Take a picture of the screen" },
  { tag: "can-move-robot", label: "Move a robot" }, { tag: "can-wait", label: "Wait for something" },
] as const;

/** What the skills of a listed pack do, in words; empty for another kind or without such tags. */
export function packSkills(l: { kind: string; tags: string[] }): string[] {
  // SECURITY: only words of the menu, so a publisher's own tag such as `can-pay` is not told as a checked skill (CWE-345).
  return l.kind === "embodied-pack" || l.kind === "nxdb-pack" ? PACK_SKILLS.filter((s) => l.tags.includes(s.tag)).map((s) => s.label) : [];
}

/** Most signed test records one package can hold (crates/nexus-share/src/proof.rs `MAX_RECORDS`). */
export const MAX_PROOFS = 32;

/**
 * Reads the number of signed test records of a listing or an installed item; 0 for anything out of shape.
 *
 * @param v    the `proofs` field of the answer
 * @param kind the item's kind
 */
export function parseProofCount(v: unknown, kind: unknown): number {
  // SECURITY: only these two kinds can hold records, whatever the answer says (CWE-345); a whole number in range or
  // nothing (CWE-20).
  if (kind !== "lora" && kind !== "model") return 0;
  return typeof v === "number" && Number.isSafeInteger(v) && v > 0 ? Math.min(v, MAX_PROOFS) : 0;
}

/** What the hub's embodied commons says about a pack: people who replayed it and whether it worked. */
export interface CommonsScore {
  /** Lower bound of the share of replays that worked, in thousandths. */
  score: number;
  okVotes: number;
  failVotes: number;
  warning: boolean;
}

/** Reads the optional `commons` object; anything out of shape gives null (shown as no score). */
export function parseCommons(v: unknown, kind: unknown): CommonsScore | null {
  // SECURITY: only the two pack kinds carry this score, whatever the answer says (CWE-345); numbers are
  // range-checked (CWE-20) and shown as text.
  if (kind !== "embodied-pack" && kind !== "nxdb-pack") return null;
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const int = (x: unknown, max: number): x is number => typeof x === "number" && Number.isInteger(x) && x >= 0 && x <= max;
  if (!int(o.score, 1000) || !int(o.ok_votes, 10_000_000) || !int(o.fail_votes, 10_000_000)) return null;
  return { score: o.score, okVotes: o.ok_votes, failVotes: o.fail_votes, warning: o.warning === true };
}

/** The badges of a pack with a commons score. The wording says whose statement it is: the hub's. */
export function commonsBadges(c: CommonsScore | null): { text: string; tone: "ok" | "info" | "neutral" | "warn" }[] {
  if (!c) return [];
  const total = c.okVotes + c.failVotes;
  const out: { text: string; tone: "ok" | "info" | "neutral" | "warn" }[] = [];
  if (total === 0) out.push({ text: "Hub commons: no replays reported yet", tone: "neutral" });
  else out.push({ text: `Hub commons: ${c.okVotes} of ${total} replays worked`, tone: c.okVotes * 2 >= total ? "ok" : "neutral" });
  if (c.warning) out.push({ text: "Hub commons warning: reported as drifted", tone: "warn" });
  return out;
}

/** Benchmark scores of one listing (all 0..1000 except imported share in thousandths). */
export interface ListingScores {
  universal: number | null;
  /** Universal Score from network-verified results only. */
  universalNetwork: number | null;
  bestType: string | null;
  bestTypeScore: number | null;
  importedMilli: number;
  scorePerGib: number | null;
}

/** Reads the optional `scores` object; any malformed field drops the whole object (shown as unscored). */
export function parseScores(v: unknown): ListingScores | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  // SECURITY: range-checked numbers and an allow-listed type signature only (CWE-20); nothing is rendered as HTML.
  const score = (x: unknown): number | null | undefined =>
    x === undefined || x === null ? null : typeof x === "number" && Number.isInteger(x) && x >= 0 && x <= 1000 ? x : undefined;
  const universal = score(o.universal);
  const universalNetwork = score(o.universal_network);
  const bestTypeScore = score(o.best_type_score);
  const importedMilli = score(o.imported_milli);
  const bestType = o.best_type === undefined || o.best_type === null ? null : typeof o.best_type === "string" && /^[a-z0-9-]{1,16}$/.test(o.best_type) ? o.best_type : undefined;
  const g = o.score_per_gib;
  const scorePerGib = g === undefined || g === null ? null : typeof g === "number" && Number.isFinite(g) && g >= 0 ? g : undefined;
  if ([universal, universalNetwork, bestTypeScore, importedMilli, bestType, scorePerGib].includes(undefined) || importedMilli === null) return null;
  return {
    universal: universal as number | null,
    universalNetwork: universalNetwork as number | null,
    bestType: bestType as string | null,
    bestTypeScore: bestTypeScore as number | null,
    importedMilli: importedMilli as number,
    scorePerGib: scorePerGib as number | null,
  };
}

/** The badges a scored listing shows, in plain words. */
export function scoreBadges(s: ListingScores | null): { text: string; tone: "ok" | "info" | "neutral" }[] {
  if (!s) return [];
  const out: { text: string; tone: "ok" | "info" | "neutral" }[] = [];
  if (s.universal !== null) out.push({ text: `NEXUS score ${s.universal}`, tone: "info" });
  else out.push({ text: "NEXUS score: not enough evidence yet", tone: "neutral" });
  if (s.bestType && s.bestTypeScore !== null) out.push({ text: `Best type ${s.bestType.toUpperCase()} ${s.bestTypeScore}`, tone: "neutral" });
  if (s.universalNetwork !== null) out.push({ text: "Benchmarked by the network", tone: "ok" });
  if (s.importedMilli > 0) out.push({ text: `${Math.round(s.importedMilli / 10)} % imported from cited sources`, tone: "neutral" });
  return out;
}

/** Removes control and direction-override characters and bounds the length. */
export function cleanText(s: unknown, max = MAX_TEXT): string | null {
  if (typeof s !== "string") return null;
  // SECURITY: no control/bidi characters in titles or summaries (CWE-150); bounded (CWE-400).
  return s.replace(UNSAFE, "").slice(0, max);
}

function cleanList(v: unknown, pattern: RegExp): string[] | null {
  if (!Array.isArray(v) || v.length > MAX_LIST) return null;
  const out: string[] = [];
  for (const x of v) {
    if (typeof x !== "string" || !pattern.test(x)) return null;
    out.push(x);
  }
  return out;
}

/** Checks one listing; null when any field is out of shape. */
export function parseListing(v: unknown): Listing | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  const title = cleanText(o.title, 120);
  const summary = cleanText(o.summary);
  const licence = cleanText(o.licence, 64);
  const categories = cleanList(o.categories, /^[a-z0-9-]{1,32}(\/[a-z0-9-]{1,32})?$/);
  const tags = cleanList(o.tags, /^[a-z0-9-]{1,32}$/);
  if (
    typeof o.cid !== "string" || !CID.test(o.cid) ||
    typeof o.publisher !== "string" || !HEX64.test(o.publisher) ||
    typeof o.name !== "string" || !/^[a-z0-9-]{1,64}$/.test(o.name) ||
    typeof o.version !== "string" || !VERSION.test(o.version) ||
    typeof o.kind !== "string" || !(SHARE_KINDS as readonly string[]).includes(o.kind) ||
    typeof o.bytes !== "number" || !Number.isSafeInteger(o.bytes) || o.bytes < 0 ||
    typeof o.created_at !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(o.created_at) ||
    title === null || summary === null || licence === null || categories === null || tags === null
  ) {
    return null;
  }
  const family = o.family === null || o.family === undefined ? null : cleanText(o.family, 64);
  return {
    cid: o.cid,
    publisher: o.publisher,
    pq: o.pq === true,
    name: o.name,
    version: o.version,
    kind: o.kind as ShareKind,
    title,
    summary,
    licence,
    bytes: o.bytes,
    family,
    mature: o.mature === true,
    containsScripts: o.contains_scripts === true,
    pointerOnly: o.pointer_only === true,
    createdAt: o.created_at,
    categories,
    tags,
    scores: parseScores(o.scores),
    commons: parseCommons(o.commons, o.kind),
    proofs: parseProofCount(o.proofs, o.kind),
  };
}

/** What a person sees for a fit grade, and whether one click may apply it (plan section 4.2). */
export function gradeLabel(g: string): { label: string; oneClick: boolean; tone: "ok" | "warn" | "danger" | "neutral" } | null {
  switch (g) {
    case "exact": return { label: "Made for this model", oneClick: true, tone: "ok" };
    case "same_weights": return { label: "Same weights, other format", oneClick: true, tone: "ok" };
    case "compatible_variant": return { label: "Compatible variant", oneClick: true, tone: "ok" };
    case "reported_working": return { label: "Others report it works", oneClick: false, tone: "warn" };
    case "same_family_untested": return { label: "Same family, probably will not load", oneClick: false, tone: "warn" };
    case "unknown": return { label: "Cannot tell", oneClick: false, tone: "neutral" };
    case "incompatible": return { label: "Does not fit this model", oneClick: false, tone: "danger" };
    default: return null;
  }
}

/** Human size, binary units. */
export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "?";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return i === 0 ? `${v} B` : `${v.toFixed(v >= 10 ? 0 : 1)} ${units[i]}`;
}

/**
 * Prepares README text for the safe Markdown renderer: caps the length, removes unsafe characters and turns image
 * syntax `![alt](url)` into a plain link `[image: alt](url)` so nothing is loaded from the network.
 */
export function prepareReadme(md: unknown): { text: string; truncated: boolean } | null {
  if (typeof md !== "string") return null;
  const truncated = md.length > MAX_README_CHARS;
  const capped = md.slice(0, MAX_README_CHARS);
  // SECURITY: keep \n and \t; drop other controls and bidi overrides (CWE-150).
  const clean = capped.replace(UNSAFE, "");
  // SECURITY: remote images off (CSH-D10): an image becomes a link the person can choose to open (no auto fetch).
  // Bounded, non-nested pattern (CWE-1333).
  const text = clean.replace(/!\[([^\]\n]{0,500})\]\(/g, (_m, alt: string) => `[image: ${alt || "untitled"}](`);
  return { text, truncated };
}

/** Checks a `nexus-share preview` answer. */
export function parsePreview(v: unknown): { text: string; generated: boolean; truncated: boolean; pending?: boolean } | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  const r = prepareReadme(o.markdown);
  if (!r) return null;
  // `pending`: the package has a README, but its files are not on this computer yet.
  return { text: r.text, generated: o.generated === true, truncated: r.truncated || o.truncated === true, pending: o.pending === true };
}
