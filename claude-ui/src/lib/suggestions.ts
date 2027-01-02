/**
 * File: claude-ui/src/lib/suggestions.ts
 * Purpose: Where the "pick, don't type" boxes get their choices from (roadmap UIX-07): folders attached to the app,
 *          chat and memory sessions, installed models, and registered tools. Each hook returns an empty list when its
 *          source is not running, and the box is then a plain text box.
 * Inputs: read-only bridge calls that the app already makes elsewhere. Nothing is changed and nothing new is reachable.
 * Security: answers are treated as untrusted: each entry is checked to be a string and lists are capped by
 *           `cleanChoices` (CWE-20, CWE-400). Results stay in memory; no path or session name is written to disk.
 * Performance: an answer is shared by every box for 15 seconds, so a screen with ten boxes makes one call, not ten.
 */

import { useEffect, useState } from "react";
import type { Bridge } from "../bridge/types";
import { useBridge } from "./bridge-context";
import { cleanChoices, type Choice } from "./pickers";

/** How long an answer is reused. */
export const FRESH_MS = 15_000;

type Source = "places" | "sessions" | "models" | "tools";
type Cache = Partial<Record<Source, { at: number; answer: Promise<Choice[]> }>>;

// One cache per bridge: tests and the demo use their own bridge and never see each other's answers.
const caches = new WeakMap<Bridge, Cache>();

const str = (v: unknown): string => (typeof v === "string" ? v.trim() : "");
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const obj = (v: unknown): Record<string, unknown> => (v !== null && typeof v === "object" ? (v as Record<string, unknown>) : {});

const LOADERS: Record<Source, (b: Bridge) => Promise<Choice[]>> = {
  places: async (b) => {
    const r = await b.workspace.list();
    return r.ok ? r.workspaces.map((w) => ({ value: str(w.path), label: str(w.name), detail: str(w.path) })).filter((c) => c.value) : [];
  },
  sessions: async (b) => {
    const r = await b.proxy.call("stateDetails");
    return r.ok ? arr(obj(r.data).sessions).map(str).filter(Boolean).map((value) => ({ value })) : [];
  },
  models: async (b) => {
    const r = await b.runtime.call("models");
    const d = r.ok ? r.data : null;
    const rows = Array.isArray(d) ? d : arr(obj(d).models ?? obj(d).data);
    return rows.map((m) => str(obj(m).name) || str(obj(m).id)).filter(Boolean).map((value) => ({ value }));
  },
  tools: async (b) => {
    const r = await b.proxy.call("toolsList");
    return r.ok ? arr(obj(r.data).tools).map((t) => ({ value: str(obj(t).id), detail: str(obj(t).one_line_purpose).slice(0, 120) })).filter((c) => c.value) : [];
  },
};

/** Reads a source, or reuses an answer that is younger than FRESH_MS. A failure is an empty list, never an error. */
export function readSource(bridge: Bridge, source: Source, now = Date.now()): Promise<Choice[]> {
  let cache = caches.get(bridge);
  if (!cache) caches.set(bridge, (cache = {}));
  const hit = cache[source];
  if (hit && now - hit.at < FRESH_MS) return hit.answer;
  const answer = LOADERS[source](bridge).then(cleanChoices, () => []);
  cache[source] = { at: now, answer };
  return answer;
}

function useSource(source: Source): Choice[] {
  const bridge = useBridge();
  const [choices, setChoices] = useState<Choice[]>([]);
  useEffect(() => {
    let live = true;
    void readSource(bridge, source).then((c) => live && setChoices(c));
    return () => {
      live = false;
    };
  }, [bridge, source]);
  return choices;
}

/** Folders attached to the app. */
export const usePlaces = (): Choice[] => useSource("places");
/** Session ids the proxy knows. */
export const useSessions = (): Choice[] => useSource("sessions");
/** Models the native runtime lists. */
export const useModelNames = (): Choice[] => useSource("models");
/** Tools registered with the proxy. */
export const useToolNames = (): Choice[] => useSource("tools");
