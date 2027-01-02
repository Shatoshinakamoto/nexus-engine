/**
 * File: claude-ui/src/lib/shareRelated.ts
 * Purpose: pure logic of "Goes with" under a listed model or adapter, and of "Adapters for one of my models" (community
 *          sharing hub plan row CSH-49, docs/features/community-sharing-hub.md).
 * Security: CWE-20 / NIST SP 800-53 SI-10 (strict parsing, allow-listed relations and grades, caps), CWE-345 (a relation
 *          is told as what a publisher states, not as a proof), CWE-79 (texts are only rendered as React text nodes),
 *          CWE-209 (refusals without internals), OWASP ASVS V5.1.
 * Inputs:  the untyped JSON of `GET /v1/nexus/swarm/share/related` (crates/nexus-runtime/src/share_fit.rs).
 * Outputs: typed values and sentences. No DOM, no network.
 * Trust boundary: the runtime is local; the listings in its answer come from strangers and were verified there.
 * Dependencies: lib/sharePreview (parseListing, cleanText, grades), lib/communityItems (refusals); no third-party
 *          package.
 */
import { itemRefusal } from "./communityItems";
import { cleanText, GRADES, parseListing, type Grade, type Listing } from "./sharePreview";

/** Most rows of one answer; the runtime sends at most 50, and 200 models. */
const MAX_ROWS = 50;
const MAX_MODELS = 200;

/** How a listing relates to the item, best first (nexus-share `related.rs`). */
export const RELATIONS = ["exact_file", "same_weights", "same_layers", "same_family"] as const;
export type Relation = (typeof RELATIONS)[number];

export interface RelatedRow {
  relation: Relation;
  listing: Listing;
}

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});

/** Reads the answer about the item `cid`; null when it is not one. */
export function parseRelated(v: unknown, cid: string): RelatedRow[] | null {
  const o = rec(v);
  if (o.ok !== true || o.cid !== cid || !Array.isArray(o.listings)) return null;
  return o.listings.slice(0, MAX_ROWS).flatMap((x) => {
    const listing = parseListing(x);
    const relation = RELATIONS.find((r) => r === rec(x).relation);
    // SECURITY: only the two kinds that can go with each other, whatever the answer says (CWE-345).
    return listing && relation && (listing.kind === "lora" || listing.kind === "model") ? [{ relation, listing }] : [];
  });
}

/**
 * Why a listing is in the list, in one sentence.
 *
 * @param of   the kind of the item that was asked about
 * @param row  the related listing
 */
export function relationText(of: "lora" | "model", row: RelatedRow): string {
  const adapterAndModel = of !== row.listing.kind;
  switch (row.relation) {
    case "exact_file":
      return !adapterAndModel ? "The same model file, listed by somebody else or under another name." : of === "lora" ? "The adapter names this file as the one it was made for." : "It names this file as the one it was made for.";
    case "same_weights":
      return adapterAndModel ? "Made for the same weights in another format or quant." : "The same weights in another format or quant.";
    case "same_layers":
      return adapterAndModel ? "Every layer has the size it needs. The model may be another fine-tune, so results can differ." : "Every layer has the same size: another quant, or another fine-tune.";
    case "same_family":
      return "Same family. Its size may be another one, so check the fit after you got it.";
  }
}

/** One of the person's models to choose from. */
export interface MyModel {
  file: string;
  shown: string;
}

/** Reads the installed models; null when the answer is not one. */
export function parseMyModels(v: unknown): MyModel[] | null {
  const o = rec(v);
  if (o.ok !== true || !Array.isArray(o.models)) return null;
  return o.models.slice(0, MAX_MODELS).map(rec).flatMap((m) => {
    // The file is sent back as it came, so a name that needs cleaning is left out instead of changed.
    const file = typeof m.file === "string" && m.file.length > 0 && m.file.length <= 255 && cleanText(m.file, 255) === m.file ? m.file : null;
    return file ? [{ file, shown: cleanText(m.shown, 200) || file }] : [];
  });
}

/** A listed adapter graded for one of the person's models. */
export interface AdapterRow {
  grade: Grade;
  reason: string;
  listing: Listing;
}

export interface AdaptersFor {
  rows: AdapterRow[];
  /** Listed adapters of the same family that need other layer sizes. */
  otherSize: number;
}

/** Reads the adapters for the model `file`; null when the answer is not about it. */
export function parseAdapters(v: unknown, file: string): AdaptersFor | null {
  const o = rec(v);
  if (o.ok !== true || o.model !== file || !Array.isArray(o.listings)) return null;
  const rows = o.listings.slice(0, MAX_ROWS).flatMap((x) => {
    const listing = parseListing(x);
    const grade = GRADES.find((g) => g === rec(x).grade);
    return listing?.kind === "lora" && grade && grade !== "incompatible" ? [{ listing, grade, reason: cleanText(rec(x).reason, 300) ?? "" }] : [];
  });
  const n = o.other_size;
  return { rows, otherSize: typeof n === "number" && Number.isSafeInteger(n) && n > 0 ? n : 0 };
}

/** What was found for a model, in one sentence. */
export function adaptersText(a: AdaptersFor): string {
  const more = a.otherSize ? ` ${a.otherSize} more ${a.otherSize === 1 ? "is" : "are"} for another size of this family.` : "";
  if (!a.rows.length) return `No listed adapter fits this model.${more}`;
  return `${a.rows.length} listed ${a.rows.length === 1 ? "adapter goes" : "adapters go"} with this model, the best fit first.${more}`;
}

/** A refusal in plain words. */
export function relatedRefusal(error: string | null | undefined): string {
  const code = (cleanText(error, 300) ?? "").split(/[ :(]/, 1)[0];
  if (code === "no_such_model") return "This model is not on this computer any more. Open the list again.";
  if (code === "fit_unavailable") return "NEXUS could not look this up. The log of the runtime on Home says more.";
  return itemRefusal(error);
}
