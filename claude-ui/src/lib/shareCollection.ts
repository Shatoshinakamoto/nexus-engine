/**
 * File: claude-ui/src/lib/shareCollection.ts
 * Purpose: pure logic of "What is in it" of a community collection, and of the list of installed items offered while
 *          making one (community sharing hub plan row CSH-53, docs/features/community-sharing-hub.md).
 * Security: CWE-20 / NIST SP 800-53 SI-10 (strict parsing, caps, checked addresses), CWE-636 (an unknown withdrawal is
 *          said), CWE-79 (texts are only rendered as React text nodes), CWE-209 (refusals without internals),
 *          OWASP ASVS V5.1.
 * Inputs:  the untyped JSON of `GET /v1/nexus/swarm/share/collection` (crates/nexus-runtime/src/share_collection.rs).
 * Outputs: typed values and sentences. No DOM, no network.
 * Trust boundary: the runtime is local; the list and the facts of its items come from strangers and were verified there.
 * Dependencies: lib/sharePreview, lib/communityItems; no third-party package.
 */
import { itemRefusal, KIND_TEXT, type CommunityItem } from "./communityItems";
import { cleanText, formatBytes, SHARE_KINDS, type ShareKind } from "./sharePreview";

const ITEM_CID = /^bafkrei[a-z2-7]{52}$/;
/** Most items of a collection (nexus-share collection.rs MAX_ITEMS). */
const MAX_ITEMS = 50;

/** One item of a collection. */
export interface Member {
  cid: string;
  note: string | null;
  installed: boolean;
  /** Null: this computer cannot read its list of withdrawals. */
  withdrawn: boolean | null;
  /** Null: the item is not listed on this computer. */
  facts: { title: string; kind: ShareKind; line: string; scripts: boolean; mature: boolean; bytes: number } | null;
}

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});

/** Reads the answer about the collection `cid`; null when it is not one. */
export function parseMembers(v: unknown, cid: string): Member[] | null {
  const o = rec(v);
  if (o.ok !== true || o.cid !== cid || !Array.isArray(o.items) || o.items.length > MAX_ITEMS) return null;
  const rows = o.items.map((x): Member | null => {
    const m = rec(x);
    if (typeof m.cid !== "string" || !ITEM_CID.test(m.cid)) return null;
    const i = rec(m.item);
    const kind = SHARE_KINDS.find((k) => k === i.kind);
    const title = cleanText(i.title, 120);
    const bytes = typeof i.bytes === "number" && Number.isSafeInteger(i.bytes) && i.bytes >= 0 ? i.bytes : null;
    return {
      cid: m.cid,
      note: cleanText(m.note, 200) || null,
      installed: m.installed === true,
      withdrawn: typeof m.withdrawn === "boolean" ? m.withdrawn : null,
      facts:
        kind && title && bytes !== null
          ? {
              title, kind, bytes, scripts: i.contains_scripts === true, mature: i.mature === true,
              line: [`v${cleanText(i.version, 20) ?? "?"}`, KIND_TEXT[kind], formatBytes(bytes), cleanText(i.licence, 128) ?? "no licence given"].join(" · "),
            }
          : null,
    };
  });
  // SECURITY: a list with one bad row is no list; a shortened one would hide something from the person (CWE-451).
  return rows.every((r) => r !== null) ? rows : null;
}

/** How much of the collection is here, in one or two sentences. */
export function membersText(rows: Member[]): string {
  const here = rows.filter((r) => r.installed).length;
  const missing = rows.filter((r) => !r.installed && !r.withdrawn);
  const known = missing.filter((r) => r.facts);
  const size = known.reduce((n, r) => n + (r.facts?.bytes ?? 0), 0);
  const all = rows.length === 1 ? "1 item" : `${rows.length} items`;
  if (here === rows.length) return `${all}. You have all of it.`;
  return `${all}, ${here} of them on this computer.${known.length ? ` The missing ones that are listed here have ${formatBytes(size)}.` : ""}`;
}

/** Whether "Get this" can be offered. */
export const canGet = (m: Member): boolean => m.facts !== null && !m.installed && m.withdrawn !== true;

/** A refusal in plain words. */
export function collectionRefusal(error: string | null | undefined): string {
  const code = (cleanText(error, 300) ?? "").split(/[ :(]/, 1)[0];
  if (code === "not_here") return "The list is not on this computer yet. Get this item first; it has only a few kilobytes.";
  if (code === "bad_collection" || code === "not_a_collection") return "This item holds no valid list.";
  return itemRefusal(error);
}

/** Lines for the publish form from the installed items: address and title, without collections and withdrawn items. */
export function linesOf(items: CommunityItem[]): string {
  return items
    .filter((i) => i.kind !== "collection" && !i.withdrawn)
    .slice(0, MAX_ITEMS)
    .map((i) => `${i.cid} ${i.title ?? i.name}`.trim())
    .join("\n");
}
