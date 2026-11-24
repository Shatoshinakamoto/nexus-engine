/**
 * File: claude-ui/src/lib/bridge-context.tsx
 * Purpose: React context that hands the selected Bridge to every view, plus small helpers that turn a bridge
 *          CallResult into the `{ok, data|error}` shape `useAsync` expects and that surface declined approvals.
 * Security: the bridge object is the only way views reach the shell; no view imports Electron or Tauri APIs.
 */

import { createContext, useContext, type ReactNode } from "react";
import type { Bridge, CallResult } from "../bridge/types";
import { toast } from "./store";

const BridgeContext = createContext<Bridge | null>(null);

export function BridgeProvider({ bridge, children }: { bridge: Bridge; children: ReactNode }) {
  return <BridgeContext.Provider value={bridge}>{children}</BridgeContext.Provider>;
}

export function useBridge(): Bridge {
  const b = useContext(BridgeContext);
  if (!b) throw new Error("BridgeProvider missing");
  return b;
}

/** Converts a CallResult into the loader shape used by useAsync. */
export async function asLoad<T>(p: Promise<CallResult<T>>): Promise<{ ok: true; data: T } | { ok: false; error: string }> {
  const r = await p;
  return r.ok ? { ok: true, data: r.data } : { ok: false, error: r.error };
}

/**
 * Runs a mutating call and reports the outcome as a toast. Returns the data on success, null otherwise.
 * A declined approval is shown as information, not as an error.
 */
export async function act<T>(p: Promise<CallResult<T>>, success: string): Promise<T | null> {
  try {
    const r = await p;
    if (r.ok) {
      toast("ok", success);
      return r.data;
    }
    if (r.declined) toast("info", "Cancelled", "You declined the confirmation.");
    else toast("danger", "That did not work", r.error);
  } catch (e) {
    toast("danger", "That did not work", e instanceof Error ? e.message : String(e));
  }
  return null;
}
