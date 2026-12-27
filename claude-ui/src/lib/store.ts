/**
 * File: claude-ui/src/lib/store.ts
 * Purpose: Application state for the shared UI: current view, service statuses, config, toasts, audit entries,
 *          conversations and the local token-savings ledger. A tiny external store read through
 *          React's useSyncExternalStore (no state library dependency).
 * Inputs: bridge events from the shell, user actions from views.
 * Security: holds no secrets (the bridge never returns secret values). Conversations are persisted through the
 *          bridge vault (encrypted by the shell), never localStorage. localStorage holds only UI conveniences
 *          (sidebar collapsed) and every access is wrapped in try/catch.
 */

import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import type { AuditEntry, Bridge, ChatMessage, DesktopConfig, LogEntry, PendingApproval, PullProgress, ServiceStatus } from "../bridge/types";
import type { UiModsList } from "../bridge/ui-mods-types";
import type { Receipt } from "../shared/stream";
import { findCommand, palettePlace } from "./commandCatalog";
import { isP2pPage, readRole, resolveP2pPage, type P2pPageId, type P2pRole } from "../p2p/model";

export type ViewId =
  | "home"
  | "chat"
  | "models"
  | "tools"
  | "workflows"
  | "memory"
  | "runtime"
  | "api"
  | "connections"
  | "activity"
  | "help"
  | "settings"
  | "router"
  | "router9"
  | "omniroute"
  | "swarm"
  | "fourth"
  | "research"
  | "studio"
  | "develop"
  | "ide"
  | "artex";

export interface Toast {
  id: number;
  tone: "ok" | "danger" | "info";
  title: string;
  description?: string;
}

export interface ChatTurn extends ChatMessage {
  id: string;
  ts: number;
  model?: string;
  /** NSR-17: the model the proxy really answered with (x-nexus-served-model), when it told us. */
  servedModel?: string;
  /** NSR-17: which backend answered (x-nexus-upstream: ollama | runtime | mock | remote:<name>), when known. */
  upstream?: string;
  receipt?: Receipt | null;
  headers?: Record<string, string>;
  stats?: { promptTokens: number | null; completionTokens: number | null; totalMs: number | null } | null;
  error?: string | null;
  /** SHP-15: the provider refused this answer because the account's usage limit is reached. */
  limit?: import("./usageLimit").UsageLimit | null;
  streaming?: boolean;
  /** MPI-12: set while a streaming reply accepts added messages, and how it applies them. */
  injectMode?: "native" | "restart" | null;
  /** CAP-358: confidence colours of this reply (code points of `content`), when the runtime sent them. */
  epistemic?: import("./confidence").EpiSpan[];
  /** NXDB-PC-26: the NXDB store and the sources it gave this reply (cleaned by the shell; shown as text only). */
  nxdb?: NxdbSources | null;
  /** NXDB-PC-26: the reply stopped at its token limit (`done_reason: "length"`). */
  cutAtLimit?: boolean;
  /** SHP-9: on a Develop message of the person: the checkpoint of the files taken when it was sent, if any. */
  checkpoint?: string;
}

/** NXDB-PC-26: sources an NXDB store gave one reply; `n` is the `[n]` the reply may cite. */
export interface NxdbSources {
  store: string;
  sources: { n: number; label: string }[];
  /** An automatic store the runtime could not use (`store_missing`, ...); the reply came without its context. */
  skipped?: string;
}

export interface Conversation {
  id: string;
  title: string;
  model: string;
  createdAt: number;
  updatedAt: number;
  pinned: boolean;
  turns: ChatTurn[];
}

export interface LedgerDay {
  day: string;
  requests: number;
  saved: number;
  original: number;
}

/** The tabs of the Models page. */
export type ModelsTab = "mine" | "loaded" | "discover" | "installed" | "disk" | "get" | "verify" | "workshop" | "backends";

export interface AppState {
  view: ViewId;
  /** X5 option A: which menu the window shows. "p2p" swaps the sidebar for the P2P-AI Network menu. */
  workspace: "nexus" | "p2p";
  /** The P2P-AI Network page shown while `workspace` is "p2p". */
  p2pPage: P2pPageId;
  /** The open tab of Models, kept here so the status bar can open Models > Loaded. */
  modelsTab: ModelsTab;
  /** What this computer does in the P2P-AI network (node first). */
  p2pRole: P2pRole;
  services: ServiceStatus[];
  config: DesktopConfig | null;
  toasts: Toast[];
  audit: AuditEntry[];
  /** Confirmations waiting in the approvals inbox (PR 4c), oldest first; replaced whole by each `approvals` event. */
  approvals: PendingApproval[];
  logs: LogEntry[];
  pulls: Record<string, PullProgress>;
  conversations: Conversation[];
  activeConversation: string | null;
  ledger: LedgerDay[];
  paletteOpen: boolean;
  shortcutsOpen: boolean;
  sidebarCollapsed: boolean;
  vaultAvailable: boolean;
  /** NTI-96: an "Add to NEXUS" link the OS opened the app with, waiting for the Local connectors card to read it. */
  pendingLink: string | null;
  /** LTX-D1: the recipe a `nexus://studio/<recipe>` link names, until Studio has preselected it. */
  studioRecipe: string | null;
  /** LTX-D2: pictures from Studio for the next chat message; Chat takes them when it opens. */
  chatPictures: import("./images").AttachedImage[];
  /** NTI-125: a Connection a Discover Cloud row asked to prefill; the Connections page reads it once. */
  pendingConnection: { name: string; baseUrl: string; keyName: string; model?: string } | null;
  /** Prompt handed from the palette's "route:" command to the Tools view. */
  routeQuery: string | null;
  /** SHP-22: the command whose form is open (components/CommandForm.tsx), with values a UI mod filled in. */
  commandForm: { id: string; preset?: Record<string, unknown> } | null;
  /** SHP-22: a section of the Develop tab that the palette asked for; the tab takes it once. */
  developSection: string | null;
  /** Goes up when something outside the Develop tab changed the board, so the tab reads it again. */
  developRev: number;
  /** SHP-21: the UI mods, read by the status bar (lib/uiMods.ts); null = none could be read. */
  uiMods: UiModsList | null;
  /** True while the first-run wizard was opened again from Settings or Home (plan section 5.5). */
  setupOpen: boolean;
  /**
   * Bumped after every successful `offlineSet` (PC finding 2026-12-13): the status-bar Offline pill reads Offline
   * Mode again at once instead of keeping the value it read when the runtime started.
   */
  offlineRev: number;
}

const MAX_LOGS = 4000;
const MAX_AUDIT = 500;

function readCollapsed(): boolean {
  try {
    return window.localStorage.getItem("nexus.sidebarCollapsed") === "1";
  } catch {
    return false;
  }
}

let state: AppState = {
  view: "home",
  workspace: "nexus",
  p2pPage: "setup",
  modelsTab: "mine",
  p2pRole: "node",
  services: [],
  config: null,
  toasts: [],
  audit: [],
  approvals: [],
  logs: [],
  pulls: {},
  conversations: [],
  activeConversation: null,
  ledger: [],
  paletteOpen: false,
  shortcutsOpen: false,
  sidebarCollapsed: typeof window === "undefined" ? false : readCollapsed(),
  vaultAvailable: true,
  pendingLink: null,
  studioRecipe: null,
  chatPictures: [],
  pendingConnection: null,
  routeQuery: null,
  commandForm: null,
  developSection: null,
  developRev: 0,
  uiMods: null,
  setupOpen: false,
  offlineRev: 0,
};

const listeners = new Set<() => void>();

/** Tells every Offline Mode reader (the status-bar pill) that Offline Mode was just changed. */
export function offlineChanged(): void {
  setState((s) => ({ offlineRev: s.offlineRev + 1 }));
}

export function getState(): AppState {
  return state;
}

export function setState(patch: Partial<AppState> | ((s: AppState) => Partial<AppState>)): void {
  const next = typeof patch === "function" ? patch(state) : patch;
  state = { ...state, ...next };
  // Any immediate update also delivers a pending deferred one (they share the one state object).
  if (deferredTimer !== null) {
    clearTimeout(deferredTimer);
    deferredTimer = null;
  }
  for (const l of listeners) l();
}

/** One frame at 60 Hz: deferred updates reach the views at most this often. */
export const DEFERRED_NOTIFY_MS = 16;
let deferredTimer: ReturnType<typeof setTimeout> | null = null;

/**
 * LC-64 (latency list): like {@link setState}, but the views are told at most once per frame. The state itself is
 * updated at once, so every reader (`getState`, the next render, the save path) sees the latest value; only the
 * re-render is batched. Used for streamed reply text, which can arrive several times per frame on fast models,
 * where one render per piece made long chats stutter. Any {@link setState} in between delivers it immediately.
 *
 * Security: no new input; the patch comes from the same code paths as before. The timer is bounded to one
 * pending notification (CWE-400).
 */
export function setStateDeferred(patch: Partial<AppState> | ((s: AppState) => Partial<AppState>)): void {
  const next = typeof patch === "function" ? patch(state) : patch;
  state = { ...state, ...next };
  if (deferredTimer !== null) return;
  deferredTimer = setTimeout(() => {
    deferredTimer = null;
    for (const l of listeners) l();
  }, DEFERRED_NOTIFY_MS);
}

/** Adds a store listener (React views use it through `useApp`; tests use it directly). Returns the remover. */
export function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Selects a slice of state; re-renders only when the selected value changes (Object.is). */
export function useApp<T>(selector: (s: AppState) => T): T {
  return useSyncExternalStore(
    subscribe,
    () => selector(state),
    () => selector(state),
  );
}

/* ------------------------------------------------------------------ actions */

let toastSeq = 1;
export function toast(tone: Toast["tone"], title: string, description?: string): void {
  const id = toastSeq++;
  setState((s) => ({ toasts: [...s.toasts.slice(-3), { id, tone, title, description }] }));
  setTimeout(() => dismissToast(id), tone === "danger" ? 8000 : 4500);
}

export function dismissToast(id: number): void {
  setState((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
}

export function navigate(view: ViewId): void {
  // Going to a NEXUS view always returns to the NEXUS workspace (X5), so a palette entry or shell link never lands
  // on a hidden menu.
  setState({ view, workspace: "nexus", paletteOpen: false });
}

/**
 * SHP-22: starts a command of the command table, from the palette or a UI mod: opens its form, or the panel of the
 * Develop tab where its button is. SECURITY: names outside the table do nothing (CWE-749).
 */
export function openCommand(id: string, preset?: Record<string, unknown>): boolean {
  const c = findCommand(id);
  const place = c ? palettePlace(c) : null;
  if (!c || !place) return false;
  if (place === "form") setState({ commandForm: { id: c.id, preset }, paletteOpen: false });
  else {
    navigate("develop");
    setState({ developSection: place });
  }
  return true;
}

/** Opens Models > Loaded (what is in memory now, with Eject). */
export function openLoadedModels(): void {
  setState({ modelsTab: "loaded" });
  navigate("models");
}

/** Opens a P2P-AI Network page (X5). SECURITY: the id is allow-listed and must exist for the current role (CWE-20). */
export function openP2pPage(page: unknown): void {
  setState((s) => ({
    workspace: "p2p",
    p2pPage: isP2pPage(page) ? resolveP2pPage(s.p2pRole, page) : "setup",
    paletteOpen: false,
  }));
}

/** Switches between the NEXUS and P2P-AI Network menus. */
export function setWorkspace(workspace: "nexus" | "p2p"): void {
  setState({ workspace: workspace === "p2p" ? "p2p" : "nexus", paletteOpen: false });
}

/** Changes the P2P-AI role; the page stays when the new role still has it, otherwise Setup. */
export function setP2pRole(role: unknown): void {
  setState((s) => {
    const p2pRole = readRole(role);
    return { p2pRole, p2pPage: resolveP2pPage(p2pRole, s.p2pPage) };
  });
}

/** Shows the first-run wizard again (it saves nothing until its last step). */
export function openSetup(): void {
  setState({ setupOpen: true, paletteOpen: false, shortcutsOpen: false });
}

export function setSidebarCollapsed(collapsed: boolean): void {
  try {
    window.localStorage.setItem("nexus.sidebarCollapsed", collapsed ? "1" : "0");
  } catch {
    /* storage blocked: keep the in-memory value only */
  }
  setState({ sidebarCollapsed: collapsed });
}

export function upsertService(status: ServiceStatus): void {
  setState((s) => {
    const i = s.services.findIndex((x) => x.id === status.id);
    const services = [...s.services];
    if (i === -1) services.push(status);
    else services[i] = status;
    return { services };
  });
}

export function pushLog(entry: LogEntry): void {
  setState((s) => ({ logs: s.logs.length >= MAX_LOGS ? [...s.logs.slice(-MAX_LOGS + 1), entry] : [...s.logs, entry] }));
}

/** Most waiting confirmations kept for the inbox (the shells allow 5; a larger list is cut, CWE-400). */
const MAX_APPROVALS = 20;

/** Replaces the approvals inbox with the shell's list. */
export function setApprovals(items: PendingApproval[]): void {
  setState(() => ({ approvals: items.slice(0, MAX_APPROVALS) }));
}

export function pushAudit(entry: AuditEntry): void {
  setState((s) => ({ audit: [entry, ...s.audit].slice(0, MAX_AUDIT) }));
}

export function today(now = new Date()): string {
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-${String(now.getDate()).padStart(2, "0")}`;
}

/** Adds one request's savings to today's ledger row and keeps 30 days. */
export function recordSavings(receipt: Receipt | null | undefined, bridge?: Bridge): void {
  const day = today();
  setState((s) => {
    const rows = [...s.ledger];
    let row = rows.find((r) => r.day === day);
    if (!row) {
      row = { day, requests: 0, saved: 0, original: 0 };
      rows.push(row);
    }
    const updated = {
      ...row,
      requests: row.requests + 1,
      saved: row.saved + (receipt?.tokensSaved ?? 0),
      original: row.original + (receipt?.originalTokens ?? 0),
    };
    const ledger = rows.map((r) => (r.day === day ? updated : r)).slice(-30);
    return { ledger };
  });
  if (bridge) void bridge.vault.write("ledger", getState().ledger);
}

/* ------------------------------------------------------------------ async hook */

export interface AsyncState<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  /** True when `data` is from an earlier successful load and the latest refresh failed. */
  stale: boolean;
  refresh: () => void;
}

/**
 * Runs `load` on mount (and on `deps` change or `intervalMs`), tracking the five view states.
 * The loader returns `{ok, data}` or `{ok:false, error}`; thrown errors are caught and shown as text.
 */
export function useAsync<T>(
  load: () => Promise<{ ok: true; data: T } | { ok: false; error: string }>,
  deps: unknown[] = [],
  intervalMs?: number,
): AsyncState<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const alive = useRef(true);
  const loadRef = useRef(load);
  loadRef.current = load;

  const run = useCallback(() => {
    setLoading(true);
    loadRef
      .current()
      .then((r) => {
        if (!alive.current) return;
        if (r.ok) {
          setData(r.data);
          setError(null);
        } else setError(r.error);
      })
      .catch((e: unknown) => alive.current && setError(e instanceof Error ? e.message : String(e)))
      .finally(() => alive.current && setLoading(false));
  }, []);

  useEffect(() => {
    alive.current = true;
    run();
    let timer: ReturnType<typeof setInterval> | undefined;
    if (intervalMs) {
      timer = setInterval(() => {
        if (document.visibilityState === "visible") run();
      }, intervalMs);
    }
    return () => {
      alive.current = false;
      if (timer) clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, intervalMs]);

  return { data, error, loading, stale: data !== null && error !== null, refresh: run };
}

/**
 * The current time, refreshed every `intervalMs`. Views use it for "in the last hour" counts so store selectors
 * stay pure functions of state (useSyncExternalStore requires a stable snapshot between calls).
 */
export function useNow(intervalMs = 60_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(timer);
  }, [intervalMs]);
  return now;
}

export function newId(prefix: string): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return `${prefix}_${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}
