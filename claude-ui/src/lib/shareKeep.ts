/**
 * File: claude-ui/src/lib/shareKeep.ts
 * Purpose: pure logic of "Keep available" under an installed community item and of the space for shared items (community
 *          sharing hub plan rows CSH-51 and CSH-52, docs/features/community-sharing-hub.md).
 * Security: CWE-20 / NIST SP 800-53 SI-10 (strict parsing, caps), CWE-345 (a promise of others is told as a promise, not
 *          as a fact), CWE-359 (says what becomes public before the shell asks), CWE-209 (refusals without internals),
 *          CWE-79 (texts are only rendered as React text nodes), OWASP ASVS V5.1.
 * Inputs:  the untyped JSON of `/v1/nexus/swarm/share/{keep,keep/stop,keep/help,keepers,needed,space}`
 *          (crates/nexus-runtime/src/share_keep.rs).
 * Outputs: typed values and sentences. No DOM, no network.
 * Trust boundary: the runtime is local; how many others keep an item comes from signed promises that it checked.
 * Dependencies: lib/sharePreview (cleanText), lib/communityHub and lib/communityItems (refusals); no third-party package.
 */
import { hubRefusal } from "./communityHub";
import { itemRefusal } from "./communityItems";
import { cleanText } from "./sharePreview";

/** The periods the window offers; the runtime takes 1 to 30 days. */
export const KEEP_DAYS = [7, 14, 30] as const;
/** The runtime's own limits. */
export const MAX_SPACE_GB = 2000;
const MAX_ITEMS = 500;
const ITEM_CID = /^bafkrei[a-z2-7]{52}$/;

/** One promise of this computer. */
export interface KeptItem {
  cid: string;
  /** The last day, `YYYY-MM-DD`. */
  until: string;
  /** The hub knows this promise. */
  announced: boolean;
  /** False: its data is missing in the shared store. Null: the community swarm does not run, so nobody can tell. */
  held: boolean | null;
  /** Promised by this computer itself, not by a click. */
  auto: boolean;
}

/** An installed item that too few people keep, as the hub counts. */
export interface NeededItem {
  cid: string;
  title: string;
  version: string;
  bytes: number | null;
  providers: number;
  /** The last day that is covered, or null. */
  until: string | null;
}

/** The checked answer of `shareKeeps`. */
export interface KeepState {
  /** The community swarm runs, so items are served now. */
  running: boolean;
  items: KeptItem[];
  usedBytes: number | null;
  capGb: number;
  /** This computer may keep items that need it by itself. */
  help: boolean;
  /** Why the hub was not told about the promise that was just made (a code), or null. */
  notTold: string | null;
}

/** Who else promised to keep an item, as counted by this computer's runtime. */
export interface Keepers {
  providers: number;
  publisherOnline: boolean;
  /** The last day that is covered, or null. */
  until: string | null;
}

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const count = (v: unknown): number | null => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null);
const day = (v: unknown): string | null => {
  const n = count(v);
  return n && n < 253_402_300_800 ? new Date(n * 1000).toISOString().slice(0, 10) : null;
};

/** Reads the state; null when it is not one (an older runtime or a refusal). */
export function parseKeep(v: unknown): KeepState | null {
  const o = rec(v);
  const cap = count(o.cap_gb);
  if (o.ok !== true || !Array.isArray(o.items) || !cap) return null;
  const items = o.items.slice(0, MAX_ITEMS).map(rec).flatMap((i) => {
    const until = day(i.until);
    return typeof i.cid === "string" && ITEM_CID.test(i.cid) && until
      ? [{ cid: i.cid, until, announced: i.announced === true, held: typeof i.held === "boolean" ? i.held : null, auto: i.auto === true }]
      : [];
  });
  return { running: o.running === true, items, usedBytes: count(o.used_bytes), capGb: cap, help: o.help === true, notTold: typeof o.not_told === "string" ? o.not_told : null };
}

/** Reads the answer of `shareNeeded`; null when it is not one. Rows that cannot be read are left out. */
export function parseNeeded(v: unknown): NeededItem[] | null {
  const o = rec(v);
  if (o.ok !== true || !Array.isArray(o.items)) return null;
  return o.items.slice(0, MAX_ITEMS).map(rec).flatMap((i) => {
    const providers = count(i.providers);
    const title = cleanText(i.title, 200) || cleanText(i.name, 200);
    return typeof i.cid === "string" && ITEM_CID.test(i.cid) && providers !== null && title
      ? [{ cid: i.cid, title, version: cleanText(i.version, 64) ?? "", bytes: count(i.bytes), providers, until: day(i.covered_until) }]
      : [];
  });
}

/** Why an item is on the list, in one sentence. The numbers are the hub's. */
export function neededText(n: NeededItem): string {
  const who = n.providers === 0 ? "Nobody keeps it" : n.providers === 1 ? "1 key keeps it" : `${n.providers} keys keep it`;
  const size = n.bytes === null ? "" : ` It takes ${gb(n.bytes)}.`;
  return `${who}${n.until && n.providers ? `, the longest until ${n.until}` : ""}.${size}`;
}

/** Reads the answer of `shareKeepers` about `cid`; null when it is not one. */
export function parseKeepers(v: unknown, cid: string): Keepers | null {
  const o = rec(v);
  const providers = count(o.providers);
  if (o.ok !== true || o.cid !== cid || providers === null) return null;
  return { providers, publisherOnline: o.publisher_online === true, until: day(o.covered_until) };
}

/** What this computer does for an item, in one sentence. */
export function keptState(k: KeptItem | undefined, running: boolean): string {
  if (!k) return "This computer has not promised to keep this item.";
  const told = `${k.announced ? " Your hub knows it." : ""}${k.auto ? " This computer promised it by itself, as you allowed." : ""}`;
  if (!running) return `You promised to keep this item until ${k.until}, but your community swarm is off, so nobody can get it from you now.`;
  if (k.held === false) return `You promised to keep this item until ${k.until}, but its shared data is missing. Choose "Keep it available" again.`;
  return `Others can get this item from this computer until ${k.until}.${told}`;
}

/** How many others keep an item, in words. */
export function keepersText(k: Keepers): string {
  if (!k.providers) return "Nobody has told your hub that they keep this item. It may disappear when its publisher goes offline.";
  const who = k.providers === 1 ? "1 key has" : `${k.providers} keys have`;
  return `${who} promised to keep this item${k.until ? `, the longest until ${k.until}` : ""}.${k.publisherOnline ? " Its publisher is one of them." : ""}`;
}

/** Bytes as decimal GB, the unit of the limit. */
export function gb(bytes: number): string {
  const n = bytes / 1e9;
  return bytes > 0 && n < 0.1 ? "less than 0.1 GB" : `${n.toFixed(1)} GB`;
}

/** The space as the runtime takes it, or null: whole GB from 1 to 2,000. */
export function spaceOf(text: string): number | null {
  const t = text.trim();
  const n = /^\d{1,4}$/.test(t) ? Number(t) : 0;
  return n >= 1 && n <= MAX_SPACE_GB ? n : null;
}

/** Sentences for the codes of these routes. */
const SENTENCES: Record<string, string> = {
  bad_days: "An item can be kept for 1 to 30 days at a time.",
  bad_cap: `The space is a whole number from 1 to ${MAX_SPACE_GB} GB.`,
  sharing_off: "Your community swarm is off, so nobody could get the item from you. Switch it on above, then try again.",
  not_here: "The files of this item are not on this computer. Get it again first.",
  files_changed: "The files of this item have changed since it was installed, so they cannot be shared under its signature. Remove it and get it again.",
  not_kept: "This computer does not keep this item any more.",
  too_many_kept: "You keep 500 items already. Stop keeping one first.",
  store_full: "The items you promised to keep already need this space. Allow more space, or stop keeping one.",
  disk_floor: "Your drive has too little free space left for it.",
  pointer_only: "This listing only points to a place on the web, so there is nothing to share from here.",
  keep_unreadable: "NEXUS cannot read its list of the items you keep, so it changes nothing. To start with an empty list, move the file keep.json out of the swarm/share folder.",
  keep_unavailable: "NEXUS could not finish this. The log of the runtime on Home says more.",
  write_failed: "NEXUS could not save this. Check the free space of your drive.",
  bad_needed: "The hub's answer could not be read, so nothing is shown.",
  bad_leases: "The hub's answer could not be read, so nothing is shown.",
};

/** A refusal of these routes in plain words. */
export function keepRefusal(error: string | null | undefined): string {
  // The desktop shell adds a sentence to every 404; the code stands in front of it.
  const e = cleanText(error, 300) ?? "";
  const code = e.split(/[ :(]/, 1)[0];
  if (Object.hasOwn(SENTENCES, code)) return SENTENCES[code];
  if (code === "licence_pointer_only") return "The licence of this item does not allow others to get a copy from you.";
  if (/^hub_refused:404/.test(e)) return "Your hub does not list this item, or it does not collect promises.";
  if (/^hub_refused:409/.test(e)) return "Your hub already has a newer promise of yours for this item.";
  return /^(hub_|offline mode is on|no hub is set)/.test(e) ? hubRefusal(e) : itemRefusal(error);
}
