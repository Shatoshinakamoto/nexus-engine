/**
 * File: claude-ui/src/lib/networkTraining.ts
 * Purpose: Pure helpers for the desktop Network training and Adapter generations cards (roadmap NT-09): the answer
 *          shapes of `GET /v1/nexus/network/training` and `GET /v1/nexus/adapters/generations`, the request bodies the
 *          cards send, the plain-language reasons nothing is flowing, refusal summaries and a generation's lineage.
 * Inputs: runtime answers (untrusted JSON that already passed the shell's size caps) and the person's typed model name.
 * Outputs: bodies for `networkTrainingSet` / `generationsSet`, display strings and lists. No I/O.
 * Security:
 *  - A model name is checked with the runtime's own rule (1-128 characters; letters, digits, `_`, `-`, `.`; no
 *    separators, `..`, `:` or leading dot) before a request is built (CWE-20, CWE-22). The runtime checks again.
 *  - An update id must be 64 lowercase hex characters (the SHA-256 the store names files by), so no other string can
 *    reach the generations route (CWE-20).
 *  - Bodies carry only the documented keys (CWE-915); the endpoint table drops anything else too.
 *  - Lineage walking is bounded (the store holds at most 64 generations) and stops on a loop, so a hostile answer
 *    cannot hang the window (CWE-835, CWE-400).
 *  - Everything returned is plain text the cards render as React text (CWE-79).
 * Dependencies: none.
 */

/** Live state of one model in the serve loop (`network_training::LiveModel`). */
export interface NetLive {
  subscribed: boolean;
  base_sha256: string | null;
  last_error: string | null;
}

/** One checked update waiting for a round (`network_training::Pending`). */
export interface NetPending {
  update_id: string;
  signer: string;
  from_node: string;
  issued_at: number;
  received_at: number;
}

/** Per-model inbox counters (`network_training::InboxStatus`, with the replay list emptied by the runtime). */
export interface NetInbox {
  accepted: number;
  duplicates: number;
  refused: Record<string, number>;
  strikes_reported: number;
  rounds: number;
  last_round_at: number | null;
  last_round_id: string | null;
  last_round_error: string | null;
  published: string[];
  pending: NetPending[];
  /** Sybil controls (NT-10): times a new signer's update was held back from a round. */
  deferred_new?: number;
  /** Signers met in this node's rounds, how many count as established, and new-signer updates waiting. */
  signers_known?: number;
  signers_established?: number;
  waiting_new_signers?: number;
}

export interface NetModelView {
  model: string;
  enabled: boolean;
  publish: boolean;
  live?: NetLive | null;
  inbox?: NetInbox | null;
  inbox_error?: string | null;
}

/** Answer of `networkTrainingGet`. */
export interface NetTrainingView {
  ok: boolean;
  error?: string;
  loop_enabled?: boolean;
  tick_seconds?: number;
  swarm_running?: boolean;
  policy?: {
    require_dp: boolean;
    max_dp_epsilon_milli: number;
    max_rel_norm_milli: number;
    method: string;
    min_updates: number;
    max_pending: number;
    round_minutes: number;
    trusted_signers_only: boolean;
    max_new_signers?: number;
    established_hours?: number;
  };
  models?: NetModelView[];
}

export type GenerationSource = "file" | "job" | "passive" | "network";

/** One stored generation (`adapter_generations::Generation`). */
export interface Generation {
  update_id: string;
  file: string;
  parent: string | null;
  signer: string;
  rank: number;
  targets: number;
  dp_epsilon_milli: number | null;
  issued_at: number;
  expires_at: number;
  added_at: number;
  bytes: number;
  source: GenerationSource;
  /** Set for an adapter that was made from an installed community item (hub plan row CSH-48). */
  hub?: { manifest: string; strongest_milli: number } | null;
}

export interface GenerationRow {
  generation: Generation;
  parent_present: boolean | null;
  enabled: boolean;
}

export interface GenerationsModel {
  model: string;
  base_sha256: string;
  enabled: string | null;
  generations: GenerationRow[];
  last_load?: string | null;
  in_use?: string | null;
}

/** Answer of `generationsGet`. */
export interface GenerationsView {
  models: GenerationsModel[];
}

/** Longest model name the runtime accepts (`MAX_MODEL_NAME_LEN`). */
const MAX_MODEL_NAME = 128;
/** The store keeps at most this many generations per model (`adapter_generations::MAX_GENERATIONS`). */
const MAX_GENERATIONS = 64;

/**
 * Checks a model name with the runtime's rule (`server::validate_model_name`).
 * @param raw the typed name.
 * @returns null when it is acceptable, otherwise a plain reason.
 * Security: refuses separators, `..`, `:`, a leading dot and any character outside the allow-list (CWE-22, CWE-20).
 */
export function modelNameProblem(raw: string): string | null {
  const name = raw.trim();
  if (name.length === 0) return "Enter a model name.";
  if (name.length > MAX_MODEL_NAME) return "A model name has at most 128 characters.";
  // SECURITY: the same deny list as the runtime: no traversal, separators or drive colons (CWE-22).
  if (name.includes("..") || /[/\\:\0]/.test(name)) return "A model name cannot contain /, \\, : or ..";
  const clean = name.replace(/\.(nexus|nxm)$/, "");
  // SECURITY: allow-list of characters (CWE-20).
  if (clean.length === 0 || clean.startsWith(".") || !/^[A-Za-z0-9_.-]+$/.test(clean)) {
    return "Use letters, digits, _, - and . only (the name of a .nexus model in your models folder).";
  }
  return null;
}

/** True for a 64-character lowercase hex update id. */
export function isUpdateId(id: unknown): id is string {
  return typeof id === "string" && /^[0-9a-f]{64}$/.test(id);
}

/**
 * Body of `networkTrainingSet`.
 * @returns null when the name is refused. `publish` is forced off when the model is turned off, so turning a model
 *          off never leaves a stale sharing flag behind.
 */
export function networkToggleBody(model: string, enabled: boolean, publish: boolean): { model: string; enabled: boolean; publish: boolean } | null {
  if (modelNameProblem(model)) return null;
  return { model: model.trim(), enabled, publish: enabled && publish };
}

export type GenerationAction = "enable" | "disable" | "delete";

/**
 * Body of `generationsSet`.
 * @returns null when the model name or (for enable/delete) the update id is refused.
 */
export function generationBody(model: string, action: GenerationAction, updateId?: string): { model: string; action: GenerationAction; update_id?: string } | null {
  if (modelNameProblem(model)) return null;
  if (action === "disable") return { model: model.trim(), action };
  if (!isUpdateId(updateId)) return null;
  return { model: model.trim(), action, update_id: updateId };
}

/**
 * Plain-language reasons nothing is flowing for a model, most important first. Empty when it is receiving.
 * @param view the whole status answer (loop and swarm state).
 * @param m one model of it.
 * @param shareNxu the swarm's `share_nxu` switch, when known.
 */
export function networkBlockers(view: NetTrainingView, m: NetModelView, shareNxu: boolean | null): string[] {
  const out: string[] = [];
  if (!m.enabled) return ["Network training is off for this model."];
  if (view.loop_enabled === false) out.push("The runtime's network training loop is turned off (NEXUS_NETWORK_TRAINING_LOOP=0).");
  if (view.swarm_running === false) out.push("The peer swarm is off. Turn it on in the Peer swarm card above.");
  else if (shareNxu === false) out.push("The peer swarm does not share model updates. Turn on “Share model updates (.nxu)” above.");
  const err = m.live?.last_error;
  if (err && err !== "swarm_not_running" && err !== "swarm_share_nxu_off") out.push(liveErrorText(err));
  if (m.inbox_error) out.push(`The inbox could not be read: ${m.inbox_error}`);
  return out;
}

/** Plain text for the serve loop's stable error codes (see docs/features/network-training.md section 7). */
export function liveErrorText(code: string): string {
  switch (code) {
    case "swarm_not_running":
      return "The peer swarm is off.";
    case "swarm_share_nxu_off":
      return "The peer swarm does not share model updates.";
    case "drive_full":
      return "The drive with the models folder has too little free space for another update. Free space; the waiting updates are kept.";
    case "not_a_nexus_model":
      return "This model is not a .nexus file; network training works on .nexus models only.";
    case "too_few_updates":
      return "Not enough checked updates for a round yet.";
    case "new_signer_limit":
      return "Updates from signers this computer does not know yet are capped; established signers still get in.";
    case "growth_limit":
      return "The generations store reached its growth storage cap. Delete old generations or raise the growth limits.";
    default:
      return `Last problem: ${code.slice(0, 120)}`;
  }
}

/**
 * Refusals by code, largest count first, at most `limit` rows. Counts that are not finite numbers are dropped.
 */
export function refusalRows(refused: Record<string, unknown> | null | undefined, limit = 8): [string, number][] {
  if (!refused || typeof refused !== "object") return [];
  return Object.entries(refused)
    .filter((e): e is [string, number] => typeof e[1] === "number" && Number.isFinite(e[1]) && e[1] > 0)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit);
}

/** The first 12 hex characters of an id, for display. */
export function shortId(id: string | null | undefined): string {
  return typeof id === "string" && id.length > 12 ? `${id.slice(0, 12)}…` : (id ?? "");
}

/** Plain label of where a generation came from; an adapter made from a community item has its own mark (`g.hub`). */
export function sourceLabel(s: GenerationSource | string): string {
  return s === "network" ? "Network round" : s === "passive" ? "Passive training" : s === "job" ? "Training job" : s === "file" ? "File" : String(s).slice(0, 32);
}

/**
 * The lineage of a generation through its signed `parent` links, newest first, within the model's own store.
 * @returns the ids from `startId` back to the oldest stored ancestor; stops at a missing parent, a loop or 64 steps.
 */
export function generationLineage(rows: GenerationRow[], startId: string): string[] {
  const byId = new Map(rows.map((r) => [r.generation.update_id, r.generation]));
  const out: string[] = [];
  const seen = new Set<string>();
  let cur: string | null = startId;
  // SECURITY: bounded walk that stops on a loop (CWE-835).
  while (cur && byId.has(cur) && !seen.has(cur) && out.length < MAX_GENERATIONS) {
    seen.add(cur);
    out.push(cur);
    cur = byId.get(cur)?.parent ?? null;
  }
  return out;
}

/** ε from a claim in thousandths, for display ("ε ≤ 8.00", or "no DP claim"). */
export function dpLabel(milli: number | null | undefined): string {
  return typeof milli === "number" && Number.isFinite(milli) ? `ε ≤ ${(milli / 1000).toFixed(2)}` : "no DP claim";
}

/** A unix time in seconds as a short local date and time ("2 Dec 2026, 14:40"), or "—" when missing. */
export function fmtWhen(unixSeconds: number | null | undefined): string {
  if (typeof unixSeconds !== "number" || !Number.isFinite(unixSeconds) || unixSeconds <= 0) return "—";
  return new Date(unixSeconds * 1000).toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
}

/** Runtime text with every 64-hex id shortened, bounded to 200 characters, for display. */
export function shortenIds(text: string | null | undefined): string {
  return String(text ?? "")
    .slice(0, 400)
    .replace(/[0-9a-f]{64}/g, (id) => shortId(id))
    .slice(0, 200);
}

/** Differential-privacy fields of a `loraTrain` body (`dp_noise`, `dp_clip`, `dp_delta`). */
export interface LoraDpFields {
  dp_noise: number;
  dp_clip: number;
  dp_delta: number;
  dp_max_epsilon: number;
}

/**
 * Checks the Train LoRA card's differential-privacy fields with the runtime's ranges (`dp::DpParams::validate`).
 * @param on whether "Train with differential privacy" is ticked.
 * @param noise noise multiplier text (0.3 to 20).
 * @param clip per-example clip norm text (above 0, at most 100).
 * @param delta delta text (above 0, at most 0.001; plain or 1e-5 notation).
 * @param budget privacy budget text: epsilon of all DP runs on the same data together (0.1 to 100; default 8).
 * @returns `{ fields }` to spread into the body (empty when off), or `{ problem }` with a plain reason.
 * Security: allow-listed numeric ranges before a request is built (CWE-20); the runtime checks again and refuses a
 * clip or delta sent without the noise multiplier, so DP is never silently off (CWE-693).
 */
export function loraDpFields(on: boolean, noise: string, clip: string, delta: string, budget = "8"): { fields: Partial<LoraDpFields>; problem: null } | { fields: null; problem: string } {
  if (!on) return { fields: {}, problem: null };
  // SECURITY: strict number syntax (no hex, no blanks read as 0), then the runtime's ranges (CWE-20).
  const num = (t: string): number | null => (/^\s*\d+(\.\d+)?([eE]-?\d+)?\s*$/.test(t) ? Number(t.trim()) : null);
  const n = num(noise);
  if (n === null || !(n >= 0.3 && n <= 20)) return { fields: null, problem: "DP noise multiplier: a number from 0.3 to 20 (1.0 is a common start)." };
  const c = num(clip);
  if (c === null || !(c > 0 && c <= 100)) return { fields: null, problem: "DP clip norm: a number above 0, at most 100." };
  const d = num(delta);
  if (d === null || !(d > 0 && d <= 1e-3)) return { fields: null, problem: "DP delta: a number above 0, at most 0.001 (keep it below 1 / number of rows)." };
  const b = num(budget);
  if (b === null || !(b >= 0.1 && b <= 100)) return { fields: null, problem: "DP privacy budget: a number from 0.1 to 100 (ε of every DP run on this data together)." };
  return { fields: { dp_noise: n, dp_clip: c, dp_delta: d, dp_max_epsilon: b }, problem: null };
}
