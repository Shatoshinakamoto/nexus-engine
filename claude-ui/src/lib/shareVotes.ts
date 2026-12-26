/**
 * File: claude-ui/src/lib/shareVotes.ts
 * Purpose: pure logic of "Does it work?" under an installed community item (community sharing hub plan row CSH-50,
 *          docs/features/community-sharing-hub.md): what others voted on the hub, what the person voted, and whether
 *          the person can vote.
 * Security: CWE-20 / NIST SP 800-53 SI-10 (strict parsing, caps), CWE-345 (votes are what keys say; the text never
 *          calls them people or a proof), CWE-359 (the person reads what is public before the shell asks), CWE-79
 *          (texts are only rendered as React text nodes), OWASP ASVS V5.1.
 * Inputs:  the untyped JSON of `GET` and `POST /v1/nexus/swarm/share/votes` and of `POST .../share/vote`
 *          (crates/nexus-runtime/src/share_vote.rs).
 * Outputs: typed values and sentences. No DOM, no network.
 * Trust boundary: the runtime is local; the counts come from votes of strangers whose signatures it checked.
 * Dependencies: lib/sharePreview (cleanText), lib/communityHub and lib/communityItems (refusals); no third-party package.
 */
import { hubRefusal } from "./communityHub";
import { itemRefusal } from "./communityItems";
import { cleanText } from "./sharePreview";

const FILE = /^sha256:[0-9a-f]{64}$/;
/** The runtime's own limits. */
const MAX_TRIED = 16;
const MAX_COUNTS = 32;
/** Longest note, in characters. */
export const MAX_NOTE = 280;

/** What the person used the item with on this computer. */
export interface TriedWith {
  /** `sha256:<model file>`, or null for an item that stands for itself. */
  with: string | null;
  /** The name of the model here, or an empty text. */
  label: string;
}

/** Votes for one target. */
export interface VoteCount {
  /** What the votes name: a model file, another text, or null for the item itself. */
  with: string | null;
  works: number;
  broken: number;
}

/** The checked answer. */
export interface ItemVotes {
  tried: TriedWith[];
  /** The person's own votes. */
  given: { with: string | null; works: boolean; day: string }[];
  counts: VoteCount[];
  /** When the hub was asked last, or null. */
  asked: string | null;
  /** Why the person cannot vote (a code for `itemRefusal`), or null. */
  whyNot: string | null;
}

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const count = (v: unknown): number => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : 0);
const day = (v: unknown): string | null => (count(v) > 0 && count(v) < 253_402_300_800 ? new Date(count(v) * 1000).toISOString().slice(0, 10) : null);
const file = (v: unknown): string | null => (typeof v === "string" && FILE.test(v) ? v : null);

/** Reads an answer about `cid`; null when it is not one (an older runtime, a refusal or another item). */
export function parseVotes(v: unknown, cid: string): ItemVotes | null {
  const o = rec(v);
  if (o.ok !== true || o.cid !== cid) return null;
  // A target that is there but not a model file must not turn into "the item itself".
  const known = (t: Record<string, unknown>) => t.with === undefined || t.with === null || file(t.with) !== null;
  return {
    tried: list(o.tried).slice(0, MAX_TRIED).map(rec).filter(known).map((t) => ({ with: file(t.with), label: cleanText(t.label, 300)?.trim() ?? "" })),
    given: list(o.given).slice(0, MAX_TRIED).map(rec).filter((g) => known(g) && typeof g.works === "boolean").map((g) => ({ with: file(g.with), works: g.works === true, day: day(g.at) ?? "" })),
    counts: list(o.counts).slice(0, MAX_COUNTS).map(rec).map((c) => ({ with: cleanText(c.with, 160)?.trim() || null, works: count(c.works), broken: count(c.broken) })).filter((c) => c.works + c.broken > 0),
    asked: day(o.asked),
    whyNot: typeof o.why_not === "string" ? (cleanText(o.why_not, 60) ?? "votes_unavailable") : null,
  };
}

/** What a model file is called here: its name on this computer, or the start of its SHA-256. */
export function withText(w: string | null, tried: TriedWith[]): string {
  if (w === null) return "The item itself";
  const mine = tried.find((t) => t.with === w)?.label;
  if (mine) return mine;
  return FILE.test(w) ? `a model file that is not named here (${w.slice(7, 19)}…)` : w;
}

/** The votes for one target in words. */
export function countText(c: VoteCount): string {
  const n = c.works + c.broken;
  return n === 1 ? (c.works ? "1 key says it works." : "1 key says it does not work.") : `${c.works} of ${n} keys say it works.`;
}

/** The line above the counts. */
export function askedText(v: ItemVotes): string {
  if (!v.asked) return "You have not asked your hub for votes about this item yet.";
  return v.counts.length ? `Votes on your hub, read on ${v.asked}.` : `Nobody had voted on your hub when you asked on ${v.asked}.`;
}

/** The person's own vote for a target in words, or null. */
export function ownVote(v: ItemVotes, w: string | null): string | null {
  const g = v.given.find((x) => x.with === w);
  return g ? `You voted: ${g.works ? "it works" : "it does not work"}${g.day ? ` (${g.day})` : ""}. A new vote replaces it.` : null;
}

/** A note the runtime will take, or the reason why it will not. */
export function noteProblem(note: string): string | null {
  const t = note.trim();
  const odd = [...t].some((c) => {
    const n = c.codePointAt(0) ?? 0;
    return n < 32 || (n >= 127 && n < 160);
  });
  return [...t].length > MAX_NOTE || odd ? `A note has at most ${MAX_NOTE} characters, without line breaks.` : null;
}

/** A refusal of the vote routes in plain words: the hub's own answers, the shared gate of hub requests, then the codes. */
export function voteRefusal(error: string | null | undefined): string {
  const e = cleanText(error, 300) ?? "";
  if (/^hub_refused:404/.test(e)) return "Your hub does not list this item, or it does not take votes.";
  if (e === "no_identity") return "NEXUS could not read this computer's publisher key, so it cannot sign your vote.";
  if (/^hub_refused:409:own_item/.test(e)) return itemRefusal("own_item");
  if (/^hub_refused:409:scored_by_replays/.test(e)) return itemRefusal("scored_by_replays");
  return /^(hub_(refused|unreachable|timeout|settings_unreadable)|offline mode is on|no hub is set)/.test(e) ? hubRefusal(e) : itemRefusal(error);
}
