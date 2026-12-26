/**
 * File: claude-ui/src/lib/demoMode.ts
 * Purpose: SHP-23, demo mode: its switch, the wall around it, and its journal. In demo mode the window runs on the
 *          scripted fake backend (bridge/demoBridge.ts) and notes what each click would have done.
 * Inputs: `sessionStorage["nexus.demo"]`; in a plain browser also `?demo` (`?demo=still` without the script), for the
 *          click-through. Outputs: the journal, in memory.
 * Security: enterDemo/leaveDemo load the page again, so the real bridge and the demo are never in one page.
 *          `buildWall` runs before any other module of the app (bridge/demoStart.ts): localStorage becomes a memory
 *          object and every way to open a connection from the page is refused. When a part of the wall cannot be built,
 *          the app does not start (fails closed). The journal hides values with secret-looking names and is redacted
 *          (CWE-532, CWE-200). A link into the desktop cannot switch the demo on or off.
 * Dependencies: shared/redact only; this file must not import app modules, they read storage while they load.
 */

import { useSyncExternalStore } from "react";
import { redact } from "../shared/redact";

const FLAG = "nexus.demo";
/** Lines kept; the oldest go first. */
export const MAX_JOURNAL = 200;

export type DemoState = "off" | "on" | "still" | "failed";
let state: DemoState = "off";
export const demoState = (): DemoState => state;
export const demoOn = (): boolean => state === "on" || state === "still";

/** The groups of things that would have happened; texts are in the strings (`demo.would.*`). */
export type Would = "program" | "model" | "internet" | "develop" | "save" | "run" | "other";
export interface JournalLine {
  key: string;
  would: Would;
  /** The bridge method and what was given to it, redacted. */
  what: string;
  count: number;
  at: number;
}

let journal: readonly JournalLine[] = [];
const watchers = new Set<() => void>();

/** Notes one thing. The same thing again only counts up, so a poll cannot fill the journal (CWE-770). */
export function note(would: Would, what: string): void {
  const text = redact(what).slice(0, 300);
  const key = `${would} ${text}`;
  const old = journal.find((l) => l.key === key);
  journal = [{ key, would, what: text, count: (old?.count ?? 0) + 1, at: Date.now() }, ...journal.filter((l) => l !== old)].slice(0, MAX_JOURNAL);
  watchers.forEach((w) => w());
}
export const readJournal = (): readonly JournalLine[] => journal;
export function clearJournal(): void {
  journal = [];
  watchers.forEach((w) => w());
}
export const useJournal = (): readonly JournalLine[] =>
  useSyncExternalStore(
    (w) => {
      watchers.add(w);
      return () => watchers.delete(w);
    },
    readJournal,
    readJournal,
  );

/** localStorage in memory: gone with the page. */
export class MemoryStorage implements Storage {
  [name: string]: unknown;
  private readonly map = new Map<string, string>();
  get length(): number {
    return this.map.size;
  }
  clear(): void {
    this.map.clear();
  }
  getItem(k: string): string | null {
    return this.map.get(String(k)) ?? null;
  }
  key(i: number): string | null {
    return [...this.map.keys()][i] ?? null;
  }
  removeItem(k: string): void {
    this.map.delete(String(k));
  }
  setItem(k: string, v: string): void {
    this.map.set(String(k), String(v));
  }
}

const refused = (how: string): Error => {
  note("internet", how);
  return new TypeError("Demo mode opens no connection.");
};

/**
 * Replaces the storage and every way to open a connection on `win`.
 * @throws when a part cannot be replaced; the caller must not go on then.
 */
export function buildWall(win: Record<string, unknown>): void {
  const put = (on: object, name: string, value: unknown) => {
    Object.defineProperty(on, name, { value, configurable: true, writable: false });
    // SECURITY: checked, because a browser may keep its own object without an error (fails closed).
    if ((on as Record<string, unknown>)[name] !== value) throw new Error("demo wall");
  };
  put(win, "localStorage", new MemoryStorage());
  put(win, "fetch", () => Promise.reject(refused("fetch")));
  put(win, "open", () => (note("internet", "window.open"), null));
  for (const name of ["XMLHttpRequest", "WebSocket", "EventSource", "WebTransport", "RTCPeerConnection"]) {
    put(win, name, class {
      constructor() {
        throw refused(name);
      }
    });
  }
  const nav = win.navigator as object | undefined;
  if (nav) put(nav, "sendBeacon", () => (note("internet", "sendBeacon"), false));
}

/** Which mode the page asks for. `search` counts only outside the desktop. */
export function wanted(flag: string | null, search: string, inShell: boolean): DemoState {
  if (flag === "1") return "on";
  const q = inShell ? null : new URLSearchParams(search).get("demo");
  return q === null ? "off" : q === "still" ? "still" : "on";
}

/** Runs once, first of all (bridge/demoStart.ts). */
export function startDemoMode(win: Window & typeof globalThis): DemoState {
  try {
    state = wanted(win.sessionStorage.getItem(FLAG), win.location.search, "__TAURI_INTERNALS__" in win);
  } catch {
    // Without session storage there is no demo to be in.
    return (state = "off");
  }
  if (state === "off") return state;
  try {
    buildWall(win as unknown as Record<string, unknown>);
    win.document.title = "Demo - NEXUS Desktop";
  } catch {
    state = "failed";
  }
  return state;
}

/** Loads the page again in demo mode. */
export function enterDemo(): void {
  window.sessionStorage.setItem(FLAG, "1");
  window.location.reload();
}

/** Loads the page again without it; everything of the demo is gone with the page. */
export function leaveDemo(): void {
  window.sessionStorage.removeItem(FLAG);
  // Without the query, or `?demo` would start it again.
  if (window.location.search) window.location.replace(window.location.pathname);
  else window.location.reload();
}
