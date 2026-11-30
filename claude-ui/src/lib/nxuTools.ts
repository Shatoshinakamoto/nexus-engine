/**
 * File: claude-ui/src/lib/nxuTools.ts
 * Purpose: Checks and request bodies of the Model Workshop's "Updates (.nxu)" step (owner request 2026-11-30: every
 *          model capability in the desktop app). It verifies a signed `.nxu` update against a `.nexus` model
 *          (`updateVerify` -> `POST /v1/nexus/updates/verify`, like `nexus-runtime update verify`) and combines
 *          received updates into one signed update (`aggregateStart` -> `POST /v1/nexus/jobs/aggregate`, like
 *          `nexus-runtime update aggregate`; docs/commands/update.md).
 * Inputs: form values the person typed (untrusted). Outputs: a plain-English problem, or a request body.
 * Security: allow-list checks mirror the runtime's (absolute paths without "..", `.nxu` names, method allow-list,
 *           number ranges; CWE-20, CWE-22) so a bad request is explained before the confirmation dialog. The runtime
 *           re-checks everything, refuses links (CWE-59), digests the inputs and fully verifies every update before
 *           it can count (CWE-345).
 * Dependencies: none.
 */

/** The robust combination methods (runtime `aggregate.rs`). */
export type AggregateMethod = "trimmed-mean" | "median" | "multi-krum";

/** Form state of the Combine section. */
export interface AggregateForm {
  /** The `.nexus` model: its name in the models folder. */
  model: string;
  /** Optional absolute folder whose `*.nxu` files (directly in it) are combined. */
  inbox: string;
  /** Absolute `.nxu` paths, one per line. */
  updates: string;
  /** Optional absolute path of this computer's own trusted update (FLTrust weighting). */
  reference: string;
  method: AggregateMethod;
  trim: string;
  krumF: string;
  rank: string;
  minUpdates: string;
  output: string;
}

/** Limits shared with the runtime (`native_work.rs`, `aggregate_job.rs`). */
export const AGGREGATE_LIMITS = { updates: 256, rank: 64, minUpdates: 3 } as const;

const absolute = (p: string): boolean => /^(\/|[A-Za-z]:[\\/])/.test(p) && !/(^|[\\/])\.\.([\\/]|$)/.test(p) && p.length <= 4096 && !/[\u0000-\u001f]/.test(p);

/** True for an absolute `.nxu` path without "..". */
export function nxuPath(p: string): boolean {
  const t = p.trim();
  return absolute(t) && /\.nxu$/i.test(t);
}

/** The non-empty, trimmed lines of the update list, de-duplicated in order. */
export function updateLines(text: string): string[] {
  const out: string[] = [];
  for (const l of text.split(/\r?\n/)) {
    const t = l.trim();
    if (t && !out.includes(t)) out.push(t);
  }
  return out;
}

/** A whole number in [min, max] written with digits only, else null. */
function whole(text: string, min: number, max: number): number | null {
  const t = text.trim();
  if (!/^\d{1,6}$/.test(t)) return null;
  const n = Number(t);
  return n >= min && n <= max ? n : null;
}

/**
 * Explains the first problem with the Combine form, or returns null when it can be sent.
 * Security: see the file header (CWE-20, CWE-22).
 */
export function aggregateProblem(f: AggregateForm): string | null {
  if (!f.model.trim()) return "Choose the .nexus model the updates are for.";
  const lines = updateLines(f.updates);
  if (!f.inbox.trim() && lines.length === 0) return "Name an inbox folder or list update files (.nxu).";
  if (f.inbox.trim() && !absolute(f.inbox.trim())) return "Inbox: the full path of a folder, without “..”.";
  const bad = lines.find((l) => !nxuPath(l));
  if (bad !== undefined) return `Not a full .nxu path: ${bad.slice(0, 80)}`;
  if (lines.length > AGGREGATE_LIMITS.updates) return "At most 256 update files.";
  if (!f.inbox.trim() && lines.length < AGGREGATE_LIMITS.minUpdates) return "Combining needs at least 3 updates.";
  if (f.reference.trim() && !nxuPath(f.reference)) return "Reference: the full path of a .nxu file, or leave it empty.";
  if (f.reference.trim() && lines.includes(f.reference.trim())) return "The reference update cannot also be an input.";
  if (f.method === "trimmed-mean") {
    const t = Number(f.trim.trim());
    if (!/^\d*\.?\d+$/.test(f.trim.trim()) || !(t >= 0 && t < 0.5)) return "Trim: a number from 0 to below 0.5 (0.2 is usual).";
  }
  if (f.method === "multi-krum" && whole(f.krumF, 1, 4096) === null) return "Bad updates to expect: a whole number from 1.";
  if (whole(f.rank, 1, AGGREGATE_LIMITS.rank) === null) return "Rank: a whole number from 1 to 64.";
  if (whole(f.minUpdates, 3, 4096) === null) return "Fewest updates that must count: a whole number from 3.";
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(f.output.trim())) return "Output name: letters, digits, . _ - (at most 64).";
  return null;
}

/**
 * The `aggregateStart` body of a valid form (call `aggregateProblem` first). Only the chosen method's settings are
 * sent; `confirmed` is added here because the shell's native confirmation dialog runs before the call goes out.
 */
export function aggregateBody(f: AggregateForm): Record<string, unknown> {
  const body: Record<string, unknown> = {
    model: f.model.trim(),
    updates: updateLines(f.updates),
    method: f.method,
    rank: Number(f.rank.trim()),
    min_updates: Number(f.minUpdates.trim()),
    output_name: f.output.trim(),
    // SECURITY: `confirmed` only reaches the runtime after the shell's confirmation dialog let the call through.
    confirmed: true,
  };
  if (f.inbox.trim()) body.inbox = f.inbox.trim();
  if (f.reference.trim()) body.reference = f.reference.trim();
  if (f.method === "trimmed-mean") body.trim = Number(f.trim.trim());
  if (f.method === "multi-krum") body.krum_f = Number(f.krumF.trim());
  return body;
}
