/**
 * File: claude-ui/src/bridge/demoBridge.ts
 * Purpose: SHP-23: the backend of demo mode: the preview's in-memory bridge (mock.ts), a wrapper that notes in the
 *          journal what each call would have done, and a short script that makes agents ask and finish.
 * Inputs: bridge calls of the views. Outputs: demo data; journal lines (lib/demoMode.ts).
 * Security: the real bridge is not loaded in this mode (transport.ts), so no call can reach the shell. A call that is not
 *          known to only read is noted, so a new method shows up instead of hiding (fails towards showing). Values of keys
 *          and saved chats are never noted (CWE-532).
 */
import { findCommand } from "../lib/commandCatalog";
import { note, type Would } from "../lib/demoMode";
import { createMockBridge } from "./mock";
import { demoStep } from "./mockCoord";
import type { Bridge } from "./types";

/** Areas whose first argument is the action. */
const ACTION_AREAS = new Set(["proxy.call", "runtime.call", "develop.act", "coord.act", "guards.act", "docs.act"]);
/** Calls that go to the internet in the real app, also when they only read. */
const INTERNET = /^(web|github|a2a|catalog|mcp|updates|connections\.test|hub\.(search|repo|card|download$|publishers|licences|modelYaml)|models\.pull)/;
const READS = /^(get|list|info|stats|loaded|pending|on|verify|find|plan|findings|head|gitignore|status|files|read|search|diff|scan|fit|downloads|shelf|estimate|summary|logs|exportJson|fromLink|checkProgram|importPreview|bundlePreview|ollama|health|models|tools|needsYou|modelStores|apiSurface|stateCommits|jobResult)$/;
const READ_ENDS = /(Get|List|Status|Stats|Held|Wait|Preview|Explain|Traces|Validate|Read)$/;

/** Which group a call belongs to, or null when it only looks at something on this computer. */
export function wouldOf(method: string, action = ""): Would | null {
  if (INTERNET.test(method)) return "internet";
  const name = action || method.slice(method.indexOf(".") + 1);
  if (READS.test(name) || READ_ENDS.test(name)) return null;
  if (method.startsWith("services.")) return "program";
  if (method.startsWith("chat.") || method === "connections.complete") return "model";
  if (method === "code.run" || method === "browse.start" || method === "browse.pick" || /Execute$|Submit$|Start$/.test(action)) return "run";
  if (/^(develop|coord|guards|docs)\./.test(method)) return "develop";
  if (/^(config|secrets|vault|settings|modelPrefs|workspace|ide)\./.test(method)) return "save";
  return "other";
}

const HIDDEN = /key|secret|token|password|phrase|credential|authorization/i;

/** The arguments as short text without secret-looking values. */
export function describeArgs(method: string, args: unknown[]): string {
  // SECURITY: a key's value and saved chats are left out whole; only the name stays (CWE-532).
  if (/^(secrets|vault)\./.test(method)) return typeof args[0] === "string" ? args[0] : "";
  try {
    return args
      .map((a) => (typeof a === "string" ? a : JSON.stringify(a, (k, v: unknown) => (HIDDEN.test(k) ? "(hidden)" : typeof v === "string" && v.length > 80 ? `${v.slice(0, 80)}...` : v))))
      .filter(Boolean)
      .join(" ");
  } catch {
    return "";
  }
}

/** Wraps every method of a bridge so that it is noted first; objects inside are wrapped too. */
export function journaled<T extends object>(target: T, path = ""): T {
  const made = new Map<PropertyKey, unknown>();
  return new Proxy(target, {
    get(o, k) {
      const v = Reflect.get(o, k) as unknown;
      if (typeof k !== "string" || v === null || (typeof v !== "function" && typeof v !== "object")) return v;
      // Kept, so that a view sees the same function each time (effects depend on it).
      if (made.has(k)) return made.get(k);
      const here = path ? `${path}.${k}` : k;
      const w =
        typeof v === "object"
          ? journaled(v, here)
          : (...args: unknown[]) => {
              const action = ACTION_AREAS.has(here) && typeof args[0] === "string" ? args[0] : "";
              const would = wouldOf(here, action);
              if (would) {
                const title = findCommand(action)?.title;
                note(would, `${here} ${title ? `(${title}) ` : ""}${describeArgs(here, args)}`.trim());
              }
              return (v as (...a: unknown[]) => unknown).apply(o, args);
            };
      made.set(k, w);
      return w;
    },
  });
}

/** When the script does its steps, in milliseconds after the start (mockCoord.ts demoStep). */
const SCRIPT = [6_000, 25_000, 60_000];

/** The demo's bridge. `script` off keeps every screen the same for screenshots. */
export function createDemoBridge(script: boolean): Bridge {
  if (script) SCRIPT.forEach((ms, i) => setTimeout(() => demoStep(i), ms));
  return journaled(createMockBridge());
}
