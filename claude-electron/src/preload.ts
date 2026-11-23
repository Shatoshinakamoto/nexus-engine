/**
 * File: claude-electron/src/preload.ts
 * Purpose: The only code that runs with Electron APIs inside the app window. It exposes exactly one object to the
 *          page, `window.nexusTransport { call, subscribe }`, which claude-ui/src/bridge/transport.ts wraps into
 *          the typed Bridge (plan section 4).
 * Inputs: method names and payloads from the page (untrusted); events from the main process on `nexus:event`.
 * Outputs: Promises with the value from the main process, or an Error with a plain-English message.
 * Security:
 *  - Runs in an isolated world with the sandbox on (contextIsolation), so the page can never reach ipcRenderer,
 *    require or Node.js; only the two functions below cross the context bridge (CWE-94, ASVS V14.2).
 *  - Method names are checked against BRIDGE_METHODS here and again in the main process (defence in depth,
 *    CWE-749); the main process also checks the sender frame and payload size, because a compromised renderer
 *    process could skip this file.
 *  - Payloads are re-encoded as JSON (8 MiB + 64 KiB cap) before they are sent, so the main process never receives
 *    non-JSON structured-clone values from the page (CWE-20, CWE-400).
 *  - Event handlers get a copy of each event; an exception in one handler cannot stop the others.
 * Dependencies: electron (contextBridge, ipcRenderer, the only modules a sandboxed preload may load);
 *               claude-ui bridge/methods.ts (bundled in by esbuild).
 */

import { contextBridge, ipcRenderer } from "electron";
import { BRIDGE_METHODS, IPC_CALL_CHANNEL, IPC_EVENT_CHANNEL } from "../../claude-ui/src/bridge/methods.ts";

const METHODS: ReadonlySet<string> = new Set(BRIDGE_METHODS);
const MAX_PAYLOAD_CHARS = 8 * 1024 * 1024 + 64 * 1024;
const MAX_HANDLERS = 64;
const handlers = new Set<(event: unknown) => void>();

ipcRenderer.on(IPC_EVENT_CHANNEL, (_event, payload: unknown) => {
  for (const handler of [...handlers]) {
    try {
      handler(payload);
    } catch {
      // One failing view must not stop events for the others.
    }
  }
});

type Reply = { ok: true; value: unknown } | { ok: false; code?: string; error?: string };

contextBridge.exposeInMainWorld("nexusTransport", {
  /** Calls one bridge method; resolves with its value or rejects with an Error carrying the shell's message. */
  async call(method: unknown, payload: unknown): Promise<unknown> {
    if (typeof method !== "string" || !METHODS.has(method)) throw new Error("That feature does not exist in this version of NEXUS Desktop.");
    let text: string | undefined;
    try {
      text = JSON.stringify(payload ?? null);
    } catch {
      throw new Error("The request contains values that are not plain data.");
    }
    if (text === undefined || text.length > MAX_PAYLOAD_CHARS) throw new Error("The request is too large.");
    const reply = (await ipcRenderer.invoke(IPC_CALL_CHANNEL, method, JSON.parse(text))) as Reply;
    if (reply && reply.ok === true) return reply.value;
    throw new Error(reply && typeof reply.error === "string" ? reply.error : "NEXUS Desktop could not finish that.");
  },
  /** Registers an event handler; returns the function that removes it. */
  subscribe(handler: unknown): () => void {
    if (typeof handler !== "function") throw new Error("An event handler must be a function.");
    if (handlers.size >= MAX_HANDLERS) throw new Error("Too many event handlers.");
    const h = handler as (event: unknown) => void;
    handlers.add(h);
    return () => {
      handlers.delete(h);
    };
  },
});
