/**
 * File: claude-ui/src/lib/shareFit.ts
 *
 * Purpose: pure logic for two parts of the Community card on the Swarm page (community sharing hub plan rows
 *          CSH-44 and CSH-45): "how does this shared adapter fit the models on my computer?" and the wider search
 *          filters (licence, size, score floor, sort, "only what fits my models", CSH-28: "only items with signed
 *          test records"). The runtime grades and searches;
 *          this file builds the two requests from what the person set and reads the answers for display.
 * Inputs:  the person's filter choices; untyped JSON answers of `GET /v1/nexus/swarm/share/fit` and
 *          `POST /v1/nexus/swarm/share/fit` (crates/nexus-runtime/src/share_fit.rs).
 * Outputs: a request body with allow-listed keys only; typed rows for the card. No DOM, no network.
 * Trust boundary: runtime answers repeat text from a publisher's signed manifest and names of local model files, so
 *          every field is type-checked, length-capped and cleaned before React shows it as text.
 * Security: CWE-20 (strict parsing, allow-listed grade names and sort values, range checks), CWE-79 (text is only
 *          ever rendered as React text nodes; control characters are removed), CWE-400 (row and text caps),
 *          CWE-74 (the request holds only the keys listed here; the bridge table encodes them), ASVS V5.1.
 * Dependencies: lib/sharePreview (cleanText, grade labels, formatBytes); no third-party package.
 */
import { GRADES, PACK_SKILLS, cleanText, formatBytes, gradeLabel, type Grade } from "./sharePreview";

/** Most model rows shown for one adapter (the runtime sends at most 200). */
export const MAX_FIT_ROWS = 200;

/** The sort choices the card offers, with their labels. */
export const SORTS = [
  { value: "newest", label: "Newest first" },
  { value: "score", label: "Highest score first" },
  { value: "smallest", label: "Smallest first" },
] as const;
export type SortChoice = (typeof SORTS)[number]["value"];

/** Size caps the card offers, in bytes (0 = any size). */
export const SIZE_CAPS = [
  { value: 0, label: "Any size" },
  { value: 1 << 30, label: "Up to 1 GB" },
  { value: 4 * (1 << 30), label: "Up to 4 GB" },
  { value: 16 * (1 << 30), label: "Up to 16 GB" },
  { value: 64 * (1 << 30), label: "Up to 64 GB" },
] as const;

/** What the person set in the search form. */
export interface SearchFilters {
  words: string;
  kind: string;
  /** Only adapters whose base is among the models installed here. */
  fitsMine: boolean;
  /** SPDX licence text, matched exactly; empty = any. */
  licence: string;
  /** Largest package size in bytes; 0 = any. */
  maxBytes: number;
  /** Smallest NEXUS Universal Score as typed (0 to 1000); empty = none. */
  minScore: string;
  sort: SortChoice;
  pqOnly: boolean;
  /** Only items whose signed file list names test records (CSH-28). */
  withProof: boolean;
  /** Only items signed with a key the person trusts (CSH-54). */
  trustedOnly: boolean;
  /** Only packs with a skill that does this: a tag of `PACK_SKILLS`, or empty (CSH-36). */
  skill: string;
  /** Also show older versions of an item. */
  olderVersions: boolean;
}

/** The form as it starts: no filters, newest first. */
export const NO_FILTERS: SearchFilters = {
  words: "",
  kind: "",
  fitsMine: false,
  licence: "",
  maxBytes: 0,
  minScore: "",
  sort: "newest",
  pqOnly: false,
  withProof: false,
  trustedOnly: false,
  skill: "",
  olderVersions: false,
};

/**
 * Builds the `shareSearch` request from the form, or says in plain words what is wrong.
 *
 * Security: allow-list validation before anything is sent (CWE-20). The runtime checks every value again; this
 * check exists so the person gets a clear sentence instead of an error code.
 *
 * @param f the form state
 * @returns the request body (only keys the bridge table passes on) or a problem sentence
 */
export function searchArgs(f: SearchFilters): { ok: true; args: Record<string, unknown> } | { ok: false; problem: string } {
  const args: Record<string, unknown> = { q: f.words.slice(0, 200) };
  if (f.fitsMine) {
    // "Fits my models" is about adapters; the runtime refuses any other kind with it.
    if (f.kind && f.kind !== "lora") return { ok: false, problem: "\"Only what fits my models\" works for adapters. Choose the kind lora or All kinds." };
    args.fits = "mine";
  }
  if (f.kind) args.kind = f.kind;
  const licence = f.licence.trim();
  if (licence) {
    // SECURITY: SPDX expression characters only, the same allow-list as the runtime (CWE-20).
    if (licence.length > 64 || !/^[A-Za-z0-9.+() -]+$/.test(licence)) return { ok: false, problem: "A licence is an SPDX name such as MIT or Apache-2.0." };
    args.licence = licence;
  }
  if (f.maxBytes > 0 && Number.isSafeInteger(f.maxBytes)) args.max_bytes = f.maxBytes;
  const score = f.minScore.trim();
  if (score) {
    if (!/^\d{1,4}$/.test(score) || Number(score) < 1 || Number(score) > 1000) return { ok: false, problem: "The smallest score is a whole number from 1 to 1000." };
    args.min_score = Number(score);
  }
  if (f.sort !== "newest") args.sort = f.sort;
  if (f.pqOnly) args.pq = true;
  if (f.withProof) args.with_proof = true;
  if (f.trustedOnly) args.trusted = true;
  if (f.skill) {
    // SECURITY: a tag of the menu only (CWE-20).
    if (!PACK_SKILLS.some((s) => s.tag === f.skill)) return { ok: false, problem: "Choose a skill from the list." };
    if (f.kind && f.kind !== "embodied-pack" && f.kind !== "nxdb-pack") return { ok: false, problem: "\"What a pack can do\" works for packs. Choose a kind of pack or All kinds." };
    args.tag = f.skill;
  }
  if (f.olderVersions) args.latest = false;
  return { ok: true, args };
}

/** How many filters beyond words and kind are set (shown on the "More filters" button). */
export function activeFilterCount(f: SearchFilters): number {
  return (
    Number(f.fitsMine) + Number(f.licence.trim() !== "") + Number(f.maxBytes > 0) + Number(f.minScore.trim() !== "") +
    Number(f.sort !== "newest") + Number(f.pqOnly) + Number(f.withProof) + Number(f.trustedOnly) + Number(f.skill !== "") + Number(f.olderVersions)
  );
}

/** One installed model graded against the adapter. */
export interface FitRow {
  /** The name the runtime serves the model under. */
  name: string;
  /** The name a person knows the model by: a file name, or its name in Ollama or LM Studio. */
  shown: string;
  /** The id of the model in this list: a file name, or the served name of a model from another app's folder. */
  file: string;
  bytes: number;
  format: string;
  family: string | null;
  grade: Grade;
  reason: string;
  /** Shape-proven grades only: the adapter may be applied without an extra confirm. */
  oneClick: boolean;
  /** The file was hashed before, so "Exact" could be told apart. */
  hashed: boolean;
  /** Reading the whole file once could still improve this grade. */
  hashHelps: boolean;
}

/** What the adapter says about its base model. */
export interface FitAdapter {
  format: string;
  rank: number;
  baseName: string | null;
  baseFamily: string | null;
  /** True when the adapter names the exact base file by its SHA-256. */
  namesBaseFile: boolean;
}

/** The parsed answer of `GET share/fit`. */
export interface FitAnswer {
  adapter: FitAdapter;
  rows: FitRow[];
  /** More models are installed than were graded. */
  more: boolean;
}

function isGrade(g: unknown): g is Grade {
  return typeof g === "string" && (GRADES as readonly string[]).includes(g);
}

/**
 * Reads one model row. Returns null for anything malformed, so a bad row is dropped, not shown.
 *
 * Security: the grade must be one of the known names; `oneClick` is taken from the grade table here, never from the
 * answer alone, so a wrong answer cannot turn an unproven grade into a one-click apply (CWE-20, CWE-345).
 */
export function parseFitRow(v: unknown): FitRow | null {
  if (typeof v !== "object" || v === null) return null;
  const o = v as Record<string, unknown>;
  const name = cleanText(o.name, 128);
  const file = cleanText(o.file, 255);
  if (!name || !file || !isGrade(o.grade)) return null;
  const bytes = typeof o.bytes === "number" && Number.isSafeInteger(o.bytes) && o.bytes >= 0 ? o.bytes : 0;
  const label = gradeLabel(o.grade);
  return {
    name,
    // A runtime from before 2026-12-22 sends no such name.
    shown: cleanText(o.shown, 300) || name,
    file,
    bytes,
    format: cleanText(o.format, 32) ?? "unknown",
    family: cleanText(o.family, 64),
    grade: o.grade,
    reason: cleanText(o.reason, 400) ?? "",
    oneClick: o.one_click === true && label?.oneClick === true,
    hashed: o.hashed === true,
    hashHelps: o.hash_helps === true,
  };
}

/** Reads the answer of `GET share/fit`; null when it is not a fit answer. */
export function parseFit(v: unknown): FitAnswer | null {
  if (typeof v !== "object" || v === null) return null;
  const o = v as Record<string, unknown>;
  if (o.ok !== true || !Array.isArray(o.models)) return null;
  const a = (typeof o.adapter === "object" && o.adapter !== null ? o.adapter : {}) as Record<string, unknown>;
  const base = (typeof a.base === "object" && a.base !== null ? a.base : {}) as Record<string, unknown>;
  const rows = o.models.slice(0, MAX_FIT_ROWS).map(parseFitRow).filter((r): r is FitRow => r !== null);
  return {
    adapter: {
      format: cleanText(a.format, 32) ?? "unknown",
      rank: typeof a.rank === "number" && Number.isSafeInteger(a.rank) && a.rank > 0 ? a.rank : 0,
      baseName: cleanText(base.name, 200),
      baseFamily: cleanText(base.family, 64),
      namesBaseFile: typeof base.sha256 === "string" && /^[0-9a-f]{64}$/.test(base.sha256),
    },
    rows,
    more: o.more === true,
  };
}

/** Reads the answer of `POST share/fit` (one model row after hashing). */
export function parseFitOne(v: unknown): FitRow | null {
  if (typeof v !== "object" || v === null) return null;
  const o = v as Record<string, unknown>;
  return o.ok === true ? parseFitRow(o.model) : null;
}

/** Puts a re-graded row in place of the old one with the same file name. */
export function replaceRow(a: FitAnswer, row: FitRow): FitAnswer {
  return { ...a, rows: a.rows.map((r) => (r.file === row.file ? row : r)) };
}

/**
 * One plain sentence for the top of the list.
 *
 * @example "Fits 2 of 5 models on this computer."
 */
export function fitSummary(a: FitAnswer): string {
  if (a.rows.length === 0) return "No models are installed in the runtime's models folder, so there is nothing to compare with.";
  const good = a.rows.filter((r) => r.grade === "exact" || r.grade === "same_weights" || r.grade === "compatible_variant").length;
  const maybe = a.rows.filter((r) => r.grade === "reported_working" || r.grade === "same_family_untested").length;
  const head =
    good > 0
      ? `Fits ${good} of ${a.rows.length} ${a.rows.length === 1 ? "model" : "models"} on this computer.`
      : maybe > 0
        ? `No proven fit on this computer. ${maybe} ${maybe === 1 ? "model is" : "models are"} a possible match.`
        : "It fits none of the models on this computer.";
  return a.more ? `${head} Only the ${a.rows.length} smallest models were compared.` : head;
}

/** What the adapter says it was made for, as one line. */
export function baseLine(a: FitAdapter): string {
  const parts = [a.baseName, a.baseFamily ? `family ${a.baseFamily}` : null].filter((p): p is string => Boolean(p));
  const what = parts.length ? parts.join(", ") : "not stated";
  return `Made for: ${what}${a.namesBaseFile ? " (names the exact base file)" : ""}`;
}

/** The small line under a model's name. */
export function rowDetail(r: FitRow): string {
  return [formatBytes(r.bytes), r.format !== "unknown" ? r.format : null, r.family].filter((p): p is string => Boolean(p)).join(" · ");
}
