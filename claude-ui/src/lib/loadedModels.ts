/**
 * File: claude-ui/src/lib/loadedModels.ts
 * Purpose: the one place the window learns what is in memory now. Models > Loaded, My Models, Installed, Chat and the
 *          status bar all read it, so they cannot disagree. (Until 2026-12-26 each page read its own list: one counted
 *          3 loaded models without an Eject button, another showed Ollama's models only, and a failed refresh left an
 *          old model on the screen as if it were still loaded.)
 * Inputs: the shell's `models.loaded` answer, or the proxy's `/api/ps` answer (same shape); both untrusted.
 * Outputs: checked rows, name matching against the model lists, and a hook that refreshes them.
 * Security: every value is type-checked and bounded (CWE-20, CWE-400); names are plain text for React to escape
 *           (CWE-79); the service an eject goes to is one of two fixed words.
 * Dependencies: react; bridge types.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import type { Bridge } from "../bridge/types";
import type { LoadedSource } from "../bridge/hub-types";

/** Most rows shown (the shell already caps each service). */
export const MAX_LOADED_ROWS = 256;
/** How often the lists refresh while the window is visible. */
export const LOADED_REFRESH_MS = 5_000;

/** One loaded model or engine. */
export interface LoadedRow {
  name: string;
  source: LoadedSource;
  /** All names the model lists use for it, `name` included. */
  names: string[];
  kind: string;
  /** Memory it takes (estimate), or its file size when the service gives no estimate; null when unknown. */
  bytes: number | null;
  /** True when `bytes` is a memory figure and not the file size. */
  bytesAreMemory: boolean;
  gpuBytes: number;
  inUse: boolean;
  idleSecs: number | null;
  /** When it unloads by itself if nobody uses it (ms since 1970), or null. */
  expiresAt: number | null;
}

/** What the page shows about memory; null parts are unknown. */
export interface LoadedMemory {
  budgetBytes: number | null;
  totalBytes: number | null;
  availableBytes: number | null;
  processBytes: number | null;
}

export interface LoadedList {
  rows: LoadedRow[];
  memory: LoadedMemory;
  /** Services that run but did not answer, in words for the person. */
  problems: string[];
}

const obj = (v: unknown): Record<string, unknown> => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null);
const text = (v: unknown): string => (typeof v === "string" ? v.slice(0, 200) : "");

/** Reads a `models.loaded` / `/api/ps` answer. Anything malformed is left out, never guessed. */
export function parseLoaded(reply: unknown): LoadedList {
  const o = obj(reply);
  const rows: LoadedRow[] = [];
  const list = [...(Array.isArray(o.models) ? o.models : []), ...(Array.isArray(o.nexus_components) ? o.nexus_components : [])];
  for (const raw of list.slice(0, MAX_LOADED_ROWS)) {
    const m = obj(raw);
    const name = text(m.name) || text(m.model);
    if (!name) continue;
    const mem = obj(m.nexus_memory);
    const estimate = num(mem.estimated_bytes);
    const expires = Date.parse(text(m.expires_at));
    const extra = Array.isArray(m.nexus_names) ? m.nexus_names.slice(0, 8).map(text).filter(Boolean) : [];
    rows.push({
      name,
      source: m.nexus_source === "ollama" ? "ollama" : "runtime",
      names: [...new Set([name, ...extra])],
      kind: text(m.nexus_kind) || "text",
      bytes: estimate || num(m.size) || null,
      bytesAreMemory: Boolean(estimate) || m.nexus_source === "ollama",
      gpuBytes: num(m.size_vram) ?? 0,
      inUse: m.nexus_in_use === true,
      idleSecs: num(m.nexus_idle_secs),
      expiresAt: Number.isFinite(expires) ? expires : null,
    });
  }
  const mem = obj(o.nexus_memory);
  const sources = obj(o.nexus_sources);
  const problems = (["runtime", "ollama"] as const).flatMap((k) => {
    const s = obj(sources[k]);
    return s.state === "error" ? [`${k === "runtime" ? "The Runtime" : "Ollama"} did not say what it has loaded: ${text(s.error) || "no answer"}`] : [];
  });
  return {
    rows,
    memory: { budgetBytes: num(mem.budget_bytes) || null, totalBytes: num(mem.total_bytes), availableBytes: num(mem.available_bytes), processBytes: num(mem.process_bytes) },
    problems,
  };
}

/** A name without the parts the lists add or drop: the container suffix and Ollama's `:latest`. */
export function bareName(name: string): string {
  return name.replace(/\.(nxm|nexus|dbrt)$/, "").replace(/:latest$/, "");
}

/**
 * The loaded entry of a model-list name. An exact name of either service wins; then the bare name
 * (`foo.nxm` in the list is `foo` in memory).
 * @param label the source's own name for a directly loaded model (`details.nexus_direct_label`), when the list has one.
 */
export function findLoaded(rows: LoadedRow[], name: string, label?: string): LoadedRow | undefined {
  const wanted = label ? [name, label] : [name];
  return rows.find((r) => r.names.some((n) => wanted.includes(n))) ?? rows.find((r) => r.names.some((n) => bareName(n) === bareName(name)));
}

/** "in use", "idle 4 min · unloads in 26 min", ... */
export function stateText(r: LoadedRow, now: number): string {
  if (r.inUse) return "In use now";
  const parts: string[] = [];
  if (r.idleSecs !== null) parts.push(r.idleSecs < 60 ? "Used just now" : `Idle for ${Math.floor(r.idleSecs / 60)} min`);
  if (r.expiresAt !== null && r.expiresAt > now) parts.push(`unloads in ${Math.max(1, Math.round((r.expiresAt - now) / 60_000))} min if not used`);
  else if (r.expiresAt === null && r.source === "runtime") parts.push("stays until you eject it or memory runs low");
  return parts.join(" · ");
}

export interface LoadedState {
  /** Null until the first answer, and again when the latest refresh failed: an old list is never shown as current. */
  list: LoadedList | null;
  error: string | null;
  refresh: () => Promise<void>;
  /** Unloads one entry and refreshes; returns an error text or null. */
  eject: (row: LoadedRow) => Promise<string | null>;
}

/** Reads what is loaded now and again every {@link LOADED_REFRESH_MS} while the window is visible. */
export function useLoadedModels(bridge: Pick<Bridge, "runtimeModels">, everyMs = LOADED_REFRESH_MS): LoadedState {
  const [list, setList] = useState<LoadedList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  // Answers can overtake each other; only the newest question may change the page.
  const turn = useRef(0);
  const refresh = useCallback(async () => {
    const mine = ++turn.current;
    const r = await bridge.runtimeModels.loaded().catch((e: unknown) => ({ ok: false as const, error: e instanceof Error ? e.message : String(e) }));
    if (!alive.current || mine !== turn.current) return;
    setList(r.ok ? parseLoaded(r.data) : null);
    setError(r.ok ? null : r.error);
  }, [bridge]);
  useEffect(() => {
    alive.current = true;
    void refresh();
    const t = setInterval(() => {
      if (typeof document === "undefined" || document.visibilityState !== "hidden") void refresh();
    }, everyMs);
    return () => {
      alive.current = false;
      clearInterval(t);
    };
  }, [refresh, everyMs]);
  const eject = useCallback(
    async (row: LoadedRow) => {
      const r = await bridge.runtimeModels.eject(row.name, row.source).catch((e: unknown) => ({ ok: false as const, error: e instanceof Error ? e.message : String(e) }));
      await refresh();
      return r.ok ? null : r.error;
    },
    [bridge, refresh],
  );
  return { list, error, refresh, eject };
}
