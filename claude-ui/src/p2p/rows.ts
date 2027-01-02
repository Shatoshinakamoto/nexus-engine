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
  /** The lowest trust of the nodes that see this key's prompts; "" is the gateway's default. */
  min_trust: "" | "private" | "trusted" | "public";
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
      min_trust: k.min_trust === "private" || k.min_trust === "trusted" || k.min_trust === "public" ? k.min_trust : "",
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

/** The split-model answer (`GET .../split`), every field bounded; unknown shapes read as "not configured". */
export interface SplitView {
  configured: boolean;
  helperFound: boolean;
  modelName: string;
  arch: string;
  layers: number;
  split: number;
  backend: string;
  headGpu: number;
  tailGpu: number;
  modelBytes: number;
  engine: "auto" | "cpp" | "nexus";
  lastEngine: "" | "cpp" | "nexus";
  lastEngineReason: string;
  logs: { title: string; lines: string[] }[];
}

const whole = (v: unknown): number => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : 0);

/** Reads the split answer. Engine words are re-checked against the closed list here too (CWE-20). */
export function splitView(v: unknown): SplitView {
  const o = (typeof v === "object" && v !== null ? v : {}) as Record<string, unknown>;
  const lines = (x: unknown) => (Array.isArray(x) ? x.filter((l): l is string => typeof l === "string").slice(-12).map((l) => l.slice(0, 300)) : []);
  const word = (x: unknown): "" | "cpp" | "nexus" => (x === "cpp" || x === "nexus" ? x : "");
  return {
    configured: o.configured === true,
    helperFound: o.helper_found === true,
    modelName: str(o.model_name, 256),
    arch: str(o.arch, 64),
    layers: whole(o.layers),
    split: whole(o.split),
    backend: str(o.backend, 16),
    headGpu: whole(o.head_gpu),
    tailGpu: whole(o.tail_gpu),
    modelBytes: whole(o.model_bytes),
    engine: word(o.engine) || "auto",
    lastEngine: word(o.last_engine),
    lastEngineReason: str(o.last_engine_reason, 160),
    logs: [
      { title: "Split helper", lines: lines(o.helper_log) },
      { title: "Second GPU (tail stage)", lines: lines(o.tail_log) },
      { title: "First GPU (head node)", lines: lines(o.head_log) },
    ].filter((l) => l.lines.length > 0),
  };
}

/** A person-readable engine name (the words are allow-listed). */
export function engineName(e: string): string {
  return e === "nexus" ? "NEXUS Engine" : e === "cpp" ? "C++ runtime" : "Automatic";
}

/** Bytes as a short text (GiB or MiB), for model sizes. */
export function bytesText(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const gib = n / 1024 ** 3;
  if (gib >= 1) return `${gib.toFixed(gib >= 10 ? 0 : 1)} GiB`;
  const mib = n / 1024 ** 2;
  return mib >= 1 ? `${mib.toFixed(0)} MiB` : `${n} B`;
}

/** The three folders the Files page can list (the runtime chooses each folder; this is only the name). */
export type FilesArea = "node" | "handout" | "gateway";

/** Which folders a role may ask for: the node's folder needs a node, the others need a gateway. */
export function filesAreas(role: "node" | "both" | "gateway"): FilesArea[] {
  return role === "node" ? ["node"] : role === "gateway" ? ["gateway", "handout"] : ["node", "gateway", "handout"];
}

/** What each folder is, for the person (never a path). */
export const FILES_AREA_TEXT: Record<FilesArea, { label: string; about: string }> = {
  node: { label: "This node's folder", about: "The bundled node's own folder: its settings file and the files written for it." },
  handout: { label: "Handed-out files", about: "API-key files and join files this app wrote for you to send to someone. Their contents stay in the files." },
  gateway: { label: "Gateway setup folder", about: "The folder you ran the gateway setup in (names only; the contents of keys and certificates are never read)." },
};

/** One listed entry, bounded. */
export interface FileRow {
  name: string;
  kind: "file" | "dir" | "link" | "other";
  bytes: number;
  modified: number;
  ownerOnly: boolean;
}

/** The files answer: well-formed rows only, at most 500, names cut to 120 characters. */
export function filesView(v: unknown): { exists: boolean; truncated: boolean; rows: FileRow[] } {
  const o = (typeof v === "object" && v !== null ? v : {}) as Record<string, unknown>;
  const list = Array.isArray(o.entries) ? o.entries : [];
  const rows = list
    .filter((e): e is Record<string, unknown> => typeof e === "object" && e !== null && typeof (e as { name?: unknown }).name === "string")
    .slice(0, 500)
    .map((e) => ({
      name: str(e.name, 120),
      kind: (e.kind === "file" || e.kind === "dir" || e.kind === "link" ? e.kind : "other") as FileRow["kind"],
      bytes: whole(e.bytes),
      modified: whole(e.modified_unix),
      ownerOnly: e.owner_only === true,
    }));
  return { exists: o.exists === true, truncated: o.truncated === true, rows };
}

/** The account answer, bounded. The runtime never sends a token; nothing named like one is read here. */
export interface AccountView {
  signedIn: boolean;
  home: string;
  host: string;
  profile: { id: string; email: string; name: string; totp: boolean; passkeys: number } | null;
  mustChange: boolean;
  waiting: boolean;
  /** The sign-in page to open in a browser; only an http(s) URL is kept, anything else reads as none. */
  signInUrl: string;
  notice: string;
  suggestedHome: string;
}

/** True for a plain http(s) URL without user info (the runtime builds it from a checked home; this is a second check). */
export function isSignInUrl(v: unknown): v is string {
  if (typeof v !== "string" || v.length > 2048) return false;
  try {
    const u = new URL(v);
    return (u.protocol === "https:" || u.protocol === "http:") && u.username === "" && u.password === "";
  } catch {
    return false;
  }
}

export function accountView(v: unknown): AccountView {
  const o = (typeof v === "object" && v !== null ? v : {}) as Record<string, unknown>;
  const p = (typeof o.profile === "object" && o.profile !== null ? o.profile : null) as Record<string, unknown> | null;
  return {
    signedIn: o.signed_in === true,
    home: str(o.home, 300),
    host: str(o.host, 260),
    profile: p ? { id: str(p.id, 80), email: str(p.email, 200), name: str(p.name, 120), totp: p.totp === true, passkeys: whole(p.passkeys) } : null,
    mustChange: o.must_change === true,
    waiting: o.waiting === true,
    signInUrl: isSignInUrl(o.sign_in_url) ? o.sign_in_url : "",
    notice: str(o.notice, 300),
    suggestedHome: str(o.suggested_home, 300),
  };
}

/** One signed-in app install of the account. */
export interface SessionRow {
  id: string;
  client: string;
  device: string;
  created: number;
  lastUsed: number;
  current: boolean;
}

/** Well-formed session rows only (a session id is `[A-Za-z0-9_-]{1,80}`, the runtime's own rule), at most 100. */
export function sessionRows(v: unknown): SessionRow[] {
  const list = (v as { sessions?: unknown } | null)?.sessions;
  if (!Array.isArray(list)) return [];
  return list
    .filter((s): s is Record<string, unknown> => typeof s === "object" && s !== null && typeof (s as { id?: unknown }).id === "string" && /^[A-Za-z0-9_-]{1,80}$/.test((s as { id: string }).id))
    .slice(0, 100)
    .map((s) => ({ id: str(s.id, 80), client: str(s.client, 64), device: str(s.device, 80), created: whole(s.created), lastUsed: whole(s.last_used), current: s.current === true }));
}

/** "Name of the app" for the account service's built-in client ids; anything else is shown as sent. */
export function clientName(c: string): string {
  const known: Record<string, string> = { "p2p-desktop": "P2P-AI desktop app", "p2p-ai-ide": "P2P-AI IDE", tandemforge: "TandemForge", "p2pai-cli": "p2pai command line" };
  return Object.hasOwn(known, c) ? known[c] : c;
}
