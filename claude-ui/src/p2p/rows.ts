/**
 * File: claude-ui/src/p2p/rows.ts
 * Purpose: Pure row builders for the P2P-AI Network pages: they turn the owner-local runtime's JSON answers (an
 *          untrusted shape: the runtime relays text that other people's nodes wrote) into bounded display rows.
 * Inputs: JSON values from `p2pControlStatus`, `p2pNodeStatus`, `p2pGatewayStatus`, `p2pGatewayKeys`, and the app's
 *          audit entries.
 * Outputs: arrays of plain strings and numbers; never markup.
 * Security: every string is length-capped and every list is count-capped (CWE-400); only React text will ever show
 *          them (CWE-79); no field named like a secret is read (CWE-532).
 * Dependencies: ../bridge/types (type only).
 */

import type { AuditEntry } from "../bridge/types";

const str = (v: unknown, max: number): string => (typeof v === "string" ? v.slice(0, max) : "");

/** One API key's use this month, as the gateway reports it (the secret is never in the answer). */
export interface KeyUse {
  id: string;
  name: string;
  total_tokens: number;
  requests: number;
  monthly_cap: number | null;
}

/** Well-formed key rows only, at most 500. */
export function keyUseRows(v: unknown): KeyUse[] {
  const keys = (v as { keys?: unknown } | null)?.keys;
  if (!Array.isArray(keys)) return [];
  return keys
    .filter((k): k is Record<string, unknown> => typeof k === "object" && k !== null && typeof (k as { id?: unknown }).id === "string")
    .slice(0, 500)
    .map((k) => ({
      id: str(k.id, 64),
      name: str(k.name, 80),
      total_tokens: typeof k.total_tokens === "number" && Number.isFinite(k.total_tokens) ? k.total_tokens : 0,
      requests: typeof k.requests === "number" && Number.isFinite(k.requests) ? k.requests : 0,
      monthly_cap: typeof k.monthly_cap === "number" && Number.isFinite(k.monthly_cap) ? k.monthly_cap : null,
    }));
}

/** Totals over key rows, for the Insight page. */
export function keyTotals(rows: KeyUse[]): { keys: number; tokens: number; requests: number; overCap: string[] } {
  return {
    keys: rows.length,
    tokens: rows.reduce((a, r) => a + r.total_tokens, 0),
    requests: rows.reduce((a, r) => a + r.requests, 0),
    overCap: rows.filter((r) => r.monthly_cap !== null && r.total_tokens >= r.monthly_cap).map((r) => r.name || r.id),
  };
}

/** The node status fields the Models, Connectivity and Containers pages show (all optional, all bounded). */
export interface NodeView {
  prepared: boolean;
  nodeName: string;
  gatewayId: string;
  gatewayUrl: string;
  models: string[];
  role: string;
  modelEngine: string;
  nativeLane: boolean;
  servePublic: boolean;
  state: string;
  loaded: string[];
}

/** Reads the node status answer; unknown shapes give an unprepared, stopped node. */
export function nodeView(v: unknown): NodeView {
  const o = (typeof v === "object" && v !== null ? v : {}) as Record<string, unknown>;
  const list = (x: unknown, n: number) => (Array.isArray(x) ? x.filter((s): s is string => typeof s === "string").slice(0, n).map((s) => s.slice(0, 80)) : []);
  const running = (o.running ?? {}) as Record<string, unknown>;
  const live = (o.live ?? {}) as Record<string, unknown>;
  return {
    prepared: o.prepared === true,
    nodeName: str(o.node_name, 64),
    gatewayId: str(o.gateway_id, 64),
    gatewayUrl: str(o.gateway_url, 200),
    models: list(o.models, 32),
    role: str(o.role, 20),
    modelEngine: str(o.model_engine, 20),
    nativeLane: o.native_lane === true,
    servePublic: o.serve_public_network === true,
    state: str(running.state, 20) || "stopped",
    loaded: list(live.loaded, 32),
  };
}

/** Audit entries about P2P-AI actions (node, gateway, tool share), newest first, at most 100. */
export function p2pAuditRows(audit: readonly AuditEntry[]): AuditEntry[] {
  return audit.filter((a) => /^(p2p|toolShare)/.test(a.action)).sort((a, b) => b.ts - a.ts).slice(0, 100);
}

/** The setup command line for the args answer: program then each argument, spaces in an argument quoted. */
export function commandLine(program: unknown, args: unknown): string {
  const p = typeof program === "string" ? program : "setup.sh";
  const a = Array.isArray(args) ? args.filter((x): x is string => typeof x === "string").slice(0, 200) : [];
  return [p, ...a].map((x) => (/^[A-Za-z0-9_./:=,@%+-]+$/.test(x) ? x : `'${x.replace(/'/g, `'\\''`)}'`)).join(" ");
}
