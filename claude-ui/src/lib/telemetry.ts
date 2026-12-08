/**
 * File: claude-ui/src/lib/telemetry.ts
 * Purpose: Pure helpers for the desktop Runtime › Live telemetry tab (shared fourth mode "real-time desktop UI and
 *          CLI telemetry stream" quality): the topic filter the person types, the answer shape of
 *          `GET /v1/nexus/telemetry/recent`, merging new events into a bounded list, gap detection (events the
 *          runtime's ring dropped between two polls), and display strings.
 * Inputs: the typed topic filter (untrusted text) and runtime answers (untrusted JSON that already passed the
 *         shell's size caps).
 * Outputs: a validated filter string, typed events, display strings. No I/O.
 * Security:
 *  - Topic names are checked with the runtime's own rule `[a-z0-9_.:-]{1,64}`, at most 32 topics, before a request is
 *    built (CWE-20); the endpoint table and the runtime check again.
 *  - Every event field is type-checked and numbers must be finite; anything else is dropped (CWE-20).
 *  - The kept list is capped (MAX_EVENTS) so a busy runtime cannot grow the window's memory (CWE-400).
 *  - Values are rendered as React text by the view (CWE-79). Events carry counts and short ids only, never content.
 * Dependencies: none.
 */

/** Most topics in one filter (the runtime's MAX_TOPICS). */
export const MAX_TOPICS = 32;
/** Most events the tab keeps. */
export const MAX_EVENTS = 500;

const NAME = /^[a-z0-9_.:-]{1,64}$/;

/** One event as the runtime sends it (`telemetry_bus::TelemetryEvent`). */
export interface TelemetryEvent {
  seq: number;
  at_unix_ms: number;
  topic: string;
  id: string;
  kind: "progress" | "coverage" | "epistemic";
  value: number;
  total: number | null;
  done: boolean;
  coalesced: number;
}

/** Bus counters (`telemetry_bus::TelemetryStats`). */
export interface TelemetryStats {
  published: number;
  delivered: number;
  coalesced: number;
  dropped_invalid: number;
}

/** A parsed `/v1/nexus/telemetry/recent` answer. */
export interface TelemetryPage {
  events: TelemetryEvent[];
  stats: TelemetryStats | null;
  /** Highest seq the runtime has issued (the next poll asks for events after this). */
  last_seq: number;
  /** Oldest seq still in the runtime's ring (sent by `/v1/nexus/telemetry/recent`); events below it are gone. */
  oldest_seq?: number;
}

/**
 * Normalises a typed topic filter: lower case, split on commas or spaces, duplicates removed.
 * @returns `{ ok: true, value }` with the comma-joined list ("" = all topics), or `{ ok: false, error }`.
 */
export function parseTopicFilter(text: string): { ok: true; value: string } | { ok: false; error: string } {
  const parts = text
    .toLowerCase()
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  const unique = [...new Set(parts)];
  if (unique.length > MAX_TOPICS) return { ok: false, error: `At most ${MAX_TOPICS} topics.` };
  const bad = unique.find((t) => !NAME.test(t));
  // SECURITY: same allow-list as the runtime (CWE-20); the bad name is quoted back as plain text only.
  if (bad !== undefined) return { ok: false, error: `"${bad.slice(0, 64)}" is not a topic name (use a-z, 0-9, _ . : -).` };
  return { ok: true, value: unique.join(",") };
}

const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

function asEvent(v: unknown): TelemetryEvent | null {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const seq = num(o.seq);
  const at = num(o.at_unix_ms);
  const value = num(o.value);
  const coalesced = num(o.coalesced);
  if (seq === null || at === null || value === null || coalesced === null) return null;
  if (typeof o.topic !== "string" || !NAME.test(o.topic) || typeof o.id !== "string" || !NAME.test(o.id)) return null;
  if (o.kind !== "progress" && o.kind !== "coverage" && o.kind !== "epistemic") return null;
  if (typeof o.done !== "boolean") return null;
  const total = o.total === null || o.total === undefined ? null : num(o.total);
  if (o.total !== null && o.total !== undefined && total === null) return null;
  return { seq, at_unix_ms: at, topic: o.topic, id: o.id, kind: o.kind, value, total, done: o.done, coalesced };
}

/** Reads a `telemetryRecent` answer; malformed events are dropped, never shown. */
export function parsePage(v: unknown): TelemetryPage {
  const o = v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  const events = (Array.isArray(o.events) ? o.events : []).map(asEvent).filter((e): e is TelemetryEvent => e !== null);
  events.sort((a, b) => a.seq - b.seq);
  const s = o.stats !== null && typeof o.stats === "object" ? (o.stats as Record<string, unknown>) : null;
  const stats =
    s && [s.published, s.delivered, s.coalesced, s.dropped_invalid].every((x) => num(x) !== null)
      ? { published: s.published as number, delivered: s.delivered as number, coalesced: s.coalesced as number, dropped_invalid: s.dropped_invalid as number }
      : null;
  const last = num(o.last_seq) ?? (events.length > 0 ? events[events.length - 1].seq : 0);
  const oldest = num(o.oldest_seq);
  return oldest === null ? { events, stats, last_seq: last } : { events, stats, last_seq: last, oldest_seq: oldest };
}

/**
 * Merges a new page into the kept list (newest last, capped at MAX_EVENTS) and counts events that the runtime's ring
 * dropped between polls: the first new event's seq should follow `after` directly when nothing matching was missed.
 * Gaps are only a lower bound when a topic filter is set (other topics also use seq numbers), so the view says
 * "may have skipped" in that case.
 */
export function merge(kept: TelemetryEvent[], page: TelemetryPage, after: number, ringCap: number): { events: TelemetryEvent[]; skipped: number } {
  const fresh = page.events.filter((e) => e.seq > after);
  // Events older than the ring could hold were overwritten before this poll.
  const oldest = fresh.length > 0 ? fresh[0].seq : page.last_seq + 1;
  // Exact when the runtime reports the oldest seq still in its ring; otherwise estimate from the seq gap.
  const skipped =
    page.oldest_seq !== undefined
      ? after > 0 && page.oldest_seq > after + 1
        ? page.oldest_seq - after - 1
        : 0
      : after > 0 && page.last_seq - after > ringCap
        ? Math.max(0, oldest - after - 1)
        : 0;
  const all = kept.concat(fresh);
  return { events: all.length > MAX_EVENTS ? all.slice(all.length - MAX_EVENTS) : all, skipped };
}

/** "3 / 10", "7", or "1 (yes)" for decision events (value 0/1 with total 1). */
export function valueText(e: TelemetryEvent): string {
  const v = Number.isInteger(e.value) ? String(e.value) : e.value.toFixed(3);
  if (e.kind === "epistemic" && e.total === 1 && (e.value === 0 || e.value === 1)) return e.value === 1 ? "yes" : "no";
  return e.total === null ? v : `${v} / ${Number.isInteger(e.total) ? e.total : e.total.toFixed(3)}`;
}

/** Topic families with a plain-language label for the tab's quick filters. */
/**
 * Quick filters for the "Database" source: SQLite-NX topics published by nexus-proxy (fourth mode Domain VII
 * telemetry rows CAP-1286..1293), read through `dbTelemetryRecent`.
 */
export const DB_TOPIC_GROUPS: ReadonlyArray<{ label: string; topics: string }> = [
  { label: "Queries", topics: "db.cursor,db.hybrid,db.ledger,db.sandbox" },
  { label: "Code twin", topics: "db.twin,db.twin_sync" },
  { label: "Artifacts and sub-goals", topics: "db.exists,db.subgoal" },
];

export const TOPIC_GROUPS: ReadonlyArray<{ label: string; topics: string }> = [
  { label: "Private mesh", topics: "mesh.noise,mesh.acl,mesh.sync,mesh.skill,mesh.scrub,mesh.quarantine,mesh.diloco,mesh.tombstone" },
  { label: "Sweeps", topics: "sweep.cursor,sweep.audit,sweep.heatmap,sweep.fast_skip,sweep.quorum,sweep.coalesce,sweep.migrate,sweep.resweep" },
  { label: "Cognitive git", topics: "cognitive_git.fork,cognitive_git.revert,cognitive_git.merge" },
  { label: "Agents and memory", topics: "latent_bus.exchange,self_draft.verify,proprioception.sample,dreaming.cycle,idle.suspend" },
];
