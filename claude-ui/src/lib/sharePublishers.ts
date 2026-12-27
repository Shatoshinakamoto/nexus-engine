/**
 * File: claude-ui/src/lib/sharePublishers.ts
 * Purpose: pure logic of the publisher views on the Swarm page (community sharing hub plan rows CSH-54 and CSH-57,
 *          docs/features/community-sharing-hub.md): the list of publisher keys a person trusts, with what is new from
 *          them, and what this computer knows about one key.
 * Security: CWE-20 / NIST SP 800-53 SI-10 (every field is type-checked, counted or cleaned), CWE-345 (the key is the
 *          publisher's identity; a name is only the person's own label), CWE-451 (a withdrawn key, a version that was
 *          signed twice and an unreadable withdrawal list are always said), CWE-400 (row caps), CWE-79 (texts are only
 *          rendered as React text nodes), OWASP ASVS V5.1.
 * Inputs:  the untyped JSON of `GET /v1/nexus/swarm/share/publishers` and `GET /v1/nexus/swarm/share/publisher`
 *          (crates/nexus-runtime/src/share_publishers.rs).
 * Outputs: typed rows and sentences. No DOM, no network.
 * Trust boundary: the runtime is local, but item titles come from strangers.
 * Dependencies: lib/sharePreview (cleanText, parseListing); no third-party package.
 */
import { cleanText, parseListing, type Listing } from "./sharePreview";

const KEY = /^[0-9a-f]{64}$/;
const ITEM_CID = /^bafkrei[a-z2-7]{52}$/;
const VERSION = /^\d{1,6}\.\d{1,6}\.\d{1,6}$/;
/** The runtime's own limits. */
const MAX_TRUSTED = 256;
const MAX_NEW = 5;
const MAX_ITEMS = 100;
const MAX_CONFLICTS = 20;
/** The runtime stops counting new items here. */
const COUNT_STOPS = 200;
/** Longest label of a person for a key. */
export const MAX_LABEL = 60;

/** A new item of a trusted publisher. */
export interface NewItem {
  cid: string;
  title: string;
  version: string;
  kind: string;
}

/** One key on the person's list. */
export interface TrustedPublisher {
  key: string;
  /** The person's own label, or an empty text. */
  name: string;
  /** Items of the key that are listed on this computer. */
  items: number;
  fresh: NewItem[];
  freshTotal: number;
  /** The hub's authority has withdrawn the key; null when this computer cannot tell. */
  withdrawn: boolean | null;
}

/** A name and version that the key has signed twice with different contents. */
export interface SignedTwice {
  name: string;
  version: string;
  /** The day it was seen. */
  day: string;
}

/** What this computer knows about one key. */
export interface PublisherPage {
  key: string;
  trusted: boolean;
  name: string;
  items: number;
  versions: number;
  /** Items marked as mature, whether they are shown or not. */
  mature: number;
  firstSeen: string | null;
  signedTwice: SignedTwice[];
  listings: Listing[];
  withdrawn: boolean | null;
}

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const count = (v: unknown): number => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : 0);
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const flag = (v: unknown): boolean | null => (typeof v === "boolean" ? v : null);
const day = (v: unknown): string | null => (typeof v === "string" && /^\d{4}-\d{2}-\d{2}T/.test(v) ? v.slice(0, 10) : null);

/** True for a publisher key as the runtime writes it. */
export const isKey = (v: unknown): v is string => typeof v === "string" && KEY.test(v);

/** Reads the answer of `sharePublishers`; null when it is not one (an older runtime, or a refusal). */
export function parsePublishers(v: unknown): TrustedPublisher[] | null {
  const o = rec(v);
  if (o.ok !== true || !Array.isArray(o.trusted)) return null;
  return o.trusted.slice(0, MAX_TRUSTED).map(rec).filter((t) => isKey(t.key)).map((t) => ({
    key: t.key as string,
    name: cleanText(t.name, MAX_LABEL)?.trim() ?? "",
    items: count(t.items),
    fresh: list(t.new).slice(0, MAX_NEW).map(rec)
      .filter((n) => typeof n.cid === "string" && ITEM_CID.test(n.cid) && typeof n.version === "string" && VERSION.test(n.version))
      .map((n) => ({ cid: n.cid as string, version: n.version as string, title: cleanText(n.title, 200)?.trim() || "Untitled", kind: cleanText(n.kind, 32) ?? "" })),
    freshTotal: count(t.new_total),
    withdrawn: flag(t.withdrawn),
  }));
}

/** Reads the answer of `sharePublisher` about `key`; null when it is about another key or cannot be read. */
export function parsePublisherPage(v: unknown, key: string): PublisherPage | null {
  const o = rec(v);
  // SECURITY: an answer about another key is never shown under this one (CWE-345).
  if (o.ok !== true || !isKey(o.key) || o.key !== key) return null;
  const f = rec(o.facts);
  return {
    key,
    trusted: o.trusted === true,
    name: cleanText(o.name, MAX_LABEL)?.trim() ?? "",
    items: count(f.items),
    versions: count(f.versions),
    mature: count(f.mature),
    firstSeen: day(f.first_seen),
    signedTwice: list(f.conflicts).slice(0, MAX_CONFLICTS).map(rec)
      .filter((c) => typeof c.version === "string" && VERSION.test(c.version))
      .map((c) => ({ name: cleanText(c.name, 64) ?? "", version: c.version as string, day: day(c.seen_at) ?? "" }))
      .filter((c) => c.name !== ""),
    listings: list(o.listings).slice(0, MAX_ITEMS).map(parseListing).filter((l): l is Listing => l !== null && l.publisher === key),
    withdrawn: flag(o.withdrawn),
  };
}

/** The first 16 digits of a key, for a line of text. The whole key is shown on the publisher's page. */
export const shortKey = (key: string): string => `${key.slice(0, 16)}…`;

/** What the person calls a publisher: their own label, or the start of the key. */
export const calledPublisher = (p: { key: string; name: string }): string => p.name || `Publisher ${shortKey(p.key)}`;

/** The badge for new items, or null when there are none. */
export function freshBadge(p: TrustedPublisher): string | null {
  if (p.freshTotal === 0) return null;
  return p.freshTotal >= COUNT_STOPS ? `${COUNT_STOPS} or more new` : `${p.freshTotal} new`;
}

/** What is known about a key, as one sentence. */
export function factsText(p: PublisherPage): string {
  if (p.versions === 0) return "No item of this key is listed on this computer.";
  const items = `${p.items} ${p.items === 1 ? "item" : "items"} in ${p.versions} ${p.versions === 1 ? "version" : "versions"}`;
  const since = p.firstSeen ? ` This computer first saw the key on ${p.firstSeen}.` : "";
  return `${items} listed on this computer.${since}`;
}

/** A label the runtime will take, or the reason why it will not. */
export function labelProblem(name: string): string | null {
  const t = name.trim();
  // The same rule as the runtime: no control characters and none that change the reading direction (CWE-451).
  const odd = [...t].some((c) => {
    const n = c.codePointAt(0) ?? 0;
    return n < 32 || (n >= 127 && n < 160) || n === 0x200e || n === 0x200f || (n >= 0x2028 && n <= 0x202e) || (n >= 0x2066 && n <= 0x2069);
  });
  return [...t].length > MAX_LABEL || odd ? `A label has at most ${MAX_LABEL} characters, without line breaks.` : null;
}
