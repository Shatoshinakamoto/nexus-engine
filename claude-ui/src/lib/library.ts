/**
 * File: claude-ui/src/lib/library.ts
 * Purpose: Types and pure helpers of the desktop Library card (KNOW-21): the shapes the runtime's
 *          `/v1/nexus/library/*` routes answer with (crate `nexus-library`), plain-words summaries of what an
 *          item's licence allows, and the checked body of a one-button "find and train" rule.
 * Inputs:  JSON from the runtime (untrusted for display), the person's typing.
 * Outputs: strings for React text nodes; request bodies for `libraryOp`.
 * Security:
 *  - Everything shown is plain React text (CWE-79); links are opened only when they are https (CWE-601/CWE-79).
 *  - The rule body is built from an allow-list of fields with bounded values (CWE-20); the runtime validates it
 *    again and refuses sources that are not marked for automatic use.
 *  - The window never sends an item or a file link: `get` names a source and an id, and the runtime fetches the
 *    source's own record (CWE-345, CWE-918).
 */

/** What an item's licence allows (crate nexus-library `licence::Uses`). */
export interface LibraryUses {
  licence: { id: string; known: boolean };
  read: boolean;
  download: boolean;
  keep: boolean;
  share: boolean;
  train: boolean;
  attribution: boolean;
  reasons: string[];
}

export interface LibraryFile {
  name: string;
  url: string;
  format: string;
  size?: number | null;
  checksum?: string | null;
}

export interface LibraryItem {
  source: string;
  id: string;
  title: string;
  authors: string[];
  year?: number | null;
  kind: string;
  landing_url: string;
  summary: string;
  licence_raw: string;
  files: LibraryFile[];
  flags: string[];
}

export interface LibraryRow {
  item: LibraryItem;
  uses: LibraryUses;
}

export interface LibrarySearch {
  source: string;
  terms_url: string;
  rate_note: string;
  results: LibraryRow[];
}

export interface LibraryRecord {
  item: LibraryItem;
  uses: LibraryUses;
  terms_url: string;
  terms_checked: string;
  added_at: number;
  picked_by: string;
  files: { name: string; format: string; bytes: number; sha256: string; checksum_verified: boolean }[];
  taught: string[];
  /** Files a "download all" left out, with the reason (robots.txt, HTTP 403/404, size, type). */
  skipped?: { name: string; reason: string }[];
}

export interface LibrarySourceTerms {
  id: string;
  title: string;
  access: string;
  automated: boolean;
  terms_url: string;
  checked: string;
  rate: { min_interval_ms: number; per_minute: number };
  rate_source: string;
  notes: string;
}

export interface LibraryConfig {
  enabled: boolean;
  non_commercial: boolean;
  accept_share_alike: boolean;
  gutenberg_mirror?: string | null;
  use_system_proxy: boolean;
}

/** One line: what the licence allows, in plain words. */
export function usesLine(u: LibraryUses): string {
  const yes = (b: boolean) => (b ? "yes" : "no");
  const lic = u.licence.known ? u.licence.id : "licence unknown";
  return `${lic} · download ${yes(u.download)} · share ${yes(u.share)} · teach ${yes(u.train)}`;
}

/** Badge tone for an item: green when it may be taught, amber when it may be downloaded only, red otherwise. */
export function usesTone(u: LibraryUses): "ok" | "warn" | "danger" {
  if (u.train) return "ok";
  if (u.download) return "warn";
  return "danger";
}

/** A pacing note for one source, from its terms record. */
export function paceLine(t: LibrarySourceTerms): string {
  const s = (t.rate.min_interval_ms / 1000).toFixed(1).replace(/\.0$/, "");
  const who = t.rate_source === "published" ? "the source's limit" : "NEXUS default, no published limit";
  return `one call each ${s} s, at most ${t.rate.per_minute} a minute (${who})`;
}

/** `true` for an https link without credentials (anything else is shown as text only). */
export function safeLink(url: string): boolean {
  try {
    const u = new URL(url);
    return u.protocol === "https:" && u.username === "" && u.password === "";
  } catch {
    return false;
  }
}

/** Rule names the runtime accepts (same grammar as nexus-library auto.rs). */
const RULE_NAME = /^[a-z0-9][a-z0-9-]{0,39}$/;

/**
 * Builds the body of `libraryOp` `auto` from the card's fields, or returns the first problem.
 * @param name rule name (lowercase letters, digits, dashes)
 * @param query search words (1..300 characters)
 * @param sources picked source ids (at least one)
 * @param need "download" or "train"
 * @param maxItems 1..200
 */
export function buildAutoRule(
  name: string,
  query: string,
  sources: string[],
  need: "download" | "train",
  maxItems: number,
): { rule: Record<string, unknown> } | { problem: string } {
  if (!RULE_NAME.test(name)) return { problem: "Rule name: lowercase letters, digits and dashes, up to 40." };
  const q = query.trim();
  if (q.length === 0 || q.length > 300) return { problem: "Type what to look for (up to 300 characters)." };
  if (sources.length === 0) return { problem: "Pick at least one source." };
  if (!Number.isInteger(maxItems) || maxItems < 1 || maxItems > 200) return { problem: "Items: a whole number from 1 to 200." };
  return {
    rule: {
      name,
      query: q,
      sources: [...new Set(sources)].slice(0, 16),
      need,
      licences: [],
      formats: [],
      max_items: maxItems,
      // 512 MiB per run: well under the library's 2 GiB ceiling.
      max_bytes: 512 * 1024 * 1024,
      per_source: Math.min(20, maxItems),
    },
  };
}

/** Plain words for the runtime's fixed error codes. */
export function libraryErrorText(code: string): string {
  const map: Record<string, string> = {
    disabled: "The open library is off. Turn it on above.",
    offline_mode: "Offline mode is on, so nothing is fetched.",
    catdb_disabled: "The category database is off. Turn it on in the Category database step.",
    licence_forbids_download: "This item's licence does not allow downloading it.",
    licence_forbids_training: "This item's licence does not allow teaching it.",
    rate_limited: "The source asked NEXUS to slow down. Try again in a few minutes.",
    robots_disallow: "The source's robots.txt does not allow fetching this file.",
    key_needed: "This source needs an API key, which NEXUS does not store yet.",
    not_found: "The source has no such item.",
    nothing_to_teach: "No file of this item has text NEXUS can read (PDF and EPUB need the document converter).",
  };
  return map[code] ?? code;
}
