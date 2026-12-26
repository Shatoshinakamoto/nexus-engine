/**
 * File: claude-ui/src/lib/layoutPrefs.ts
 * Purpose: Persistent display mode (`simple` vs. `advanced`), customizable navigation layout (`order`,
 *          `hidden`, presets), and visual theme accent / UI scale preferences (`UIP-01`, `UIP-12`).
 * Inputs: user interactions from TopBar, Layout Customizer Drawer, and Settings > Appearance.
 * Outputs: filtered/ordered sidebar navigation list, `useLayoutPrefs()` React hook, and dataset updates on <html>.
 * Security: stores non-sensitive UI layout and appearance preferences in `localStorage` wrapped in try/catch;
 *           never stores secrets, URLs, or model prompts, and always validates view ids against `NAV` (CWE-20).
 * Dependencies: React, `layout/nav.ts`, `lib/store.ts`.
 */

import { useSyncExternalStore } from "react";
import { NAV, type NavItem } from "../layout/nav";
import { mergedHidden } from "../layout/hubs";
import type { ViewId } from "./store";

/**
 * Experience level (plan NTI-36, LM Studio's User / Power User / Developer switch): `simple` shows the everyday
 * views and hides advanced panels; `power` adds the engine views but keeps experimental developer tools out;
 * `advanced` (labelled "Developer") shows everything. Saved values from before NTI-36 ("simple" / "advanced") keep
 * their meaning.
 */
export type DisplayMode = "simple" | "power" | "advanced";
export type LayoutPreset = "balanced" | "consumer" | "model-lab" | "engineering" | "merged";
export type AccentId = "indigo" | "emerald" | "cyan" | "amber" | "rose";
export type UiScale = 95 | 100 | 105 | 110;

export interface LayoutPrefs {
  displayMode: DisplayMode;
  preset: LayoutPreset;
  order: ViewId[];
  hidden: ViewId[];
}

export interface AppearanceExtras {
  accent: AccentId;
  uiScale: UiScale;
}

const LAYOUT_KEY = "nexus.layoutPrefs.v1";
const APPEARANCE_KEY = "nexus.appearanceExtras.v1";
const LOCKED_VIEWS: ReadonlySet<ViewId> = new Set(["home", "settings"]);
export const SIMPLE_MODE_VIEWS: ReadonlySet<ViewId> = new Set(["home", "chat", "models", "tools", "help", "settings"]);
/** Views hidden at the Power level (developer and experimental engine tools; NTI-36). */
export const DEVELOPER_ONLY_VIEWS: ReadonlySet<ViewId> = new Set(["api", "router", "router9", "omniroute", "swarm", "fourth", "artex", "research", "ide"]);

const DEFAULT_ORDER: ViewId[] = NAV.map((n) => n.id);

export const PRESET_DEFINITIONS: Record<LayoutPreset, { label: string; description: string; displayMode: DisplayMode; order: ViewId[]; hidden: ViewId[] }> = {
  balanced: {
    label: "Balanced Studio",
    description: "Default 17-tab NEXUS layout with Work, Engine, and App groups.",
    displayMode: "advanced",
    order: [...DEFAULT_ORDER],
    hidden: [],
  },
  consumer: {
    label: "Consumer Simple",
    description: "Clean essentials only: Home, Chat, Models, Tools, Help, and Settings.",
    displayMode: "simple",
    order: [...DEFAULT_ORDER],
    hidden: [],
  },
  "model-lab": {
    label: "Model Lab",
    description: "Prioritizes Models, Router, Fourth Mode, Research, and Runtime near the top.",
    displayMode: "advanced",
    order: ["home", "models", "studio", "router", "router9", "omniroute", "fourth", "research", "runtime", "chat", "tools", "workflows", "memory", "swarm", "api", "connections", "activity", "help", "settings"],
    hidden: [],
  },
  merged: {
    label: "Merged hubs",
    description: "One sidebar entry per hub (Runtime & slicing, Routing, Tools & connections, Memory & records, Make & research); the others open from the hub's tabs.",
    displayMode: "advanced",
    order: [...DEFAULT_ORDER],
    hidden: mergedHidden(),
  },
  engineering: {
    label: "Full Engineering",
    description: "Brings Tools, Workflows, API, Swarm, and Activity forward for deep debugging.",
    displayMode: "advanced",
    order: ["home", "chat", "tools", "workflows", "memory", "api", "runtime", "swarm", "fourth", "research", "router", "router9", "omniroute", "models", "studio", "connections", "activity", "help", "settings"],
    hidden: [],
  },
};

const VALID_IDS = new Set<string>(DEFAULT_ORDER);
const ACCENTS: ReadonlySet<string> = new Set(["indigo", "emerald", "cyan", "amber", "rose"]);
const SCALES: ReadonlySet<number> = new Set([95, 100, 105, 110]);

export function defaultLayoutPrefs(): LayoutPrefs {
  return {
    displayMode: "advanced",
    preset: "balanced",
    order: [...DEFAULT_ORDER],
    hidden: [],
  };
}

export function normalizeLayoutPrefs(raw: unknown): LayoutPrefs {
  const base = defaultLayoutPrefs();
  if (!raw || typeof raw !== "object") return base;
  const o = raw as Record<string, unknown>;
  const displayMode: DisplayMode = o.displayMode === "simple" ? "simple" : o.displayMode === "power" ? "power" : "advanced";
  const preset: LayoutPreset = typeof o.preset === "string" && Object.hasOwn(PRESET_DEFINITIONS, o.preset) ? (o.preset as LayoutPreset) : "balanced";
  const seen = new Set<ViewId>();
  const order: ViewId[] = [];
  if (Array.isArray(o.order)) {
    for (const id of o.order) {
      if (typeof id === "string" && VALID_IDS.has(id) && !seen.has(id as ViewId)) {
        seen.add(id as ViewId);
        order.push(id as ViewId);
      }
    }
  }
  for (const id of DEFAULT_ORDER) {
    if (!seen.has(id)) {
      seen.add(id);
      order.push(id);
    }
  }
  const hidden: ViewId[] = [];
  if (Array.isArray(o.hidden)) {
    for (const id of o.hidden) {
      if (typeof id === "string" && VALID_IDS.has(id) && !LOCKED_VIEWS.has(id as ViewId) && !hidden.includes(id as ViewId)) {
        hidden.push(id as ViewId);
      }
    }
  }
  return { displayMode, preset, order, hidden };
}

function readLayoutPrefs(): LayoutPrefs {
  try {
    const text = window.localStorage.getItem(LAYOUT_KEY);
    return text ? normalizeLayoutPrefs(JSON.parse(text)) : defaultLayoutPrefs();
  } catch {
    return defaultLayoutPrefs();
  }
}

function readAppearanceExtras(): AppearanceExtras {
  try {
    const raw = JSON.parse(window.localStorage.getItem(APPEARANCE_KEY) ?? "{}") as Record<string, unknown>;
    const accent: AccentId = typeof raw.accent === "string" && ACCENTS.has(raw.accent) ? (raw.accent as AccentId) : "indigo";
    const s = Number(raw.uiScale);
    const uiScale: UiScale = SCALES.has(s) ? (s as UiScale) : 100;
    return { accent, uiScale };
  } catch {
    return { accent: "indigo", uiScale: 100 };
  }
}

let layoutState: LayoutPrefs = typeof window === "undefined" ? defaultLayoutPrefs() : readLayoutPrefs();
let appearanceState: AppearanceExtras = typeof window === "undefined" ? { accent: "indigo", uiScale: 100 } : readAppearanceExtras();
const subs = new Set<() => void>();

function notify() {
  for (const fn of subs) fn();
}

export function applyAppearanceExtras(extras: AppearanceExtras = appearanceState): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.dataset.accent = extras.accent;
  root.dataset.uiScale = String(extras.uiScale);
}

export function updateLayoutPrefs(fn: (cur: LayoutPrefs) => LayoutPrefs): void {
  layoutState = normalizeLayoutPrefs(fn(layoutState));
  try {
    window.localStorage.setItem(LAYOUT_KEY, JSON.stringify(layoutState));
  } catch {
    /* localStorage may be unavailable in restricted contexts */
  }
  notify();
}

/** The level in use now, for code outside a component's render. */
export function currentDisplayMode(): DisplayMode {
  return layoutState.displayMode;
}

/** True when a layout was saved here before, so the first-run default must not replace a choice already made. */
export function hasSavedLayout(): boolean {
  try {
    return window.localStorage.getItem(LAYOUT_KEY) !== null;
  } catch {
    return false;
  }
}

export function setDisplayMode(mode: DisplayMode): void {
  updateLayoutPrefs((cur) => ({ ...cur, displayMode: mode }));
}

export function applyLayoutPreset(preset: LayoutPreset): void {
  const def = PRESET_DEFINITIONS[preset];
  updateLayoutPrefs(() => ({
    displayMode: def.displayMode,
    preset,
    order: [...def.order],
    hidden: [...def.hidden],
  }));
}

export function moveNavItem(id: ViewId, delta: -1 | 1): void {
  updateLayoutPrefs((cur) => {
    const idx = cur.order.indexOf(id);
    if (idx < 0) return cur;
    const nextIdx = idx + delta;
    if (nextIdx < 0 || nextIdx >= cur.order.length) return cur;
    const copy = [...cur.order];
    [copy[idx], copy[nextIdx]] = [copy[nextIdx], copy[idx]];
    return { ...cur, order: copy };
  });
}

export function toggleNavHidden(id: ViewId, hide: boolean): void {
  if (LOCKED_VIEWS.has(id)) return;
  updateLayoutPrefs((cur) => ({
    ...cur,
    hidden: hide ? (cur.hidden.includes(id) ? cur.hidden : [...cur.hidden, id]) : cur.hidden.filter((x) => x !== id),
  }));
}

export function resetLayoutPrefs(): void {
  updateLayoutPrefs(() => defaultLayoutPrefs());
}

export function visibleNavItems(prefs: LayoutPrefs): NavItem[] {
  const hiddenSet = new Set(prefs.hidden);
  const byId = new Map(NAV.map((n) => [n.id, n]));
  return prefs.order
    .map((id) => byId.get(id))
    .filter((item): item is NavItem => {
      if (!item) return false;
      if (hiddenSet.has(item.id)) return false;
      if (prefs.displayMode === "simple" && !SIMPLE_MODE_VIEWS.has(item.id)) return false;
      if (prefs.displayMode === "power" && DEVELOPER_ONLY_VIEWS.has(item.id) && !SIMPLE_MODE_VIEWS.has(item.id)) return false;
      return true;
    });
}

export function canHideNavItem(id: ViewId): boolean {
  return !LOCKED_VIEWS.has(id);
}

export function setAppearanceExtras(patch: Partial<AppearanceExtras>): void {
  const accent = patch.accent && ACCENTS.has(patch.accent) ? patch.accent : appearanceState.accent;
  const uiScale = patch.uiScale && SCALES.has(patch.uiScale) ? patch.uiScale : appearanceState.uiScale;
  appearanceState = { accent, uiScale };
  applyAppearanceExtras(appearanceState);
  try {
    window.localStorage.setItem(APPEARANCE_KEY, JSON.stringify(appearanceState));
  } catch {
    /* ignore */
  }
  notify();
}

export function useLayoutPrefs(): LayoutPrefs {
  return useSyncExternalStore(
    (l) => {
      subs.add(l);
      return () => subs.delete(l);
    },
    () => layoutState,
    () => layoutState,
  );
}

export function useAppearanceExtras(): AppearanceExtras {
  return useSyncExternalStore(
    (l) => {
      subs.add(l);
      return () => subs.delete(l);
    },
    () => appearanceState,
    () => appearanceState,
  );
}

/** True when advanced panels (load parameters, raw estimates, developer tools) are shown at this level (NTI-36). */
export function showsAdvanced(mode: DisplayMode): boolean {
  return mode !== "simple";
}

/** True when developer-only details (hashes, raw JSON, revision ids) are shown (NTI-36). */
export function showsDeveloper(mode: DisplayMode): boolean {
  return mode === "advanced";
}

const KEEP_WARM_KEY = "nexus.chat.keepWarm";

/** NED-09: false by default so opening Chat never preloads models into RAM/CPU until opted in. */
export function keepWarmEnabled(): boolean {
  try {
    return typeof window !== "undefined" && window.localStorage.getItem(KEEP_WARM_KEY) === "1";
  } catch {
    return false;
  }
}

export function setKeepWarmEnabled(enabled: boolean): void {
  try {
    if (typeof window !== "undefined") {
      window.localStorage.setItem(KEEP_WARM_KEY, enabled ? "1" : "0");
    }
  } catch {
    // ignore storage failures
  }
}

const DYNAMIC_PEER_SCALE_KEY = "nexus.develop.dynamicPeerScale";
const DYNAMIC_PEER_TIER_KEY = "nexus.develop.peerTier";

/** DEV-ORCH-04 / CCR-2: false by default so orchestrators never scale onto external peers until opted in. */
export function dynamicPeerScalingEnabled(): boolean {
  try {
    return typeof window !== "undefined" && window.localStorage.getItem(DYNAMIC_PEER_SCALE_KEY) === "1";
  } catch {
    return false;
  }
}

export function setDynamicPeerScalingEnabled(enabled: boolean): void {
  try {
    if (typeof window !== "undefined") {
      window.localStorage.setItem(DYNAMIC_PEER_SCALE_KEY, enabled ? "1" : "0");
    }
  } catch {
    // ignore storage failures
  }
}

export function dynamicPeerTier(): "free" | "paid" | "auto" {
  try {
    const raw = typeof window !== "undefined" ? window.localStorage.getItem(DYNAMIC_PEER_TIER_KEY) : null;
    if (raw === "paid" || raw === "auto") return raw;
  } catch {
    // ignore storage failures
  }
  return "free";
}

export function setDynamicPeerTier(tier: "free" | "paid" | "auto"): void {
  try {
    if (typeof window !== "undefined") {
      window.localStorage.setItem(DYNAMIC_PEER_TIER_KEY, tier);
    }
  } catch {
    // ignore storage failures
  }
}

const MCP_ROUTE_KEY = "nexus.mcp.routeMode";
const MCP_CONTAINMENT_KEY = "nexus.mcp.containment";

export function mcpRouteMode(): "peer-sandbox" | "local-host" | "hybrid" {
  try {
    const raw = typeof window !== "undefined" ? window.localStorage.getItem(MCP_ROUTE_KEY) : null;
    if (raw === "local-host" || raw === "hybrid") return raw;
  } catch {
    // ignore
  }
  return "peer-sandbox";
}

export function setMcpRouteMode(mode: "peer-sandbox" | "local-host" | "hybrid"): void {
  try {
    if (typeof window !== "undefined") {
      window.localStorage.setItem(MCP_ROUTE_KEY, mode);
    }
  } catch {
    // ignore
  }
}

export function mcpContainmentBackend(): "bubblewrap" | "podman" | "docker" | "vm" | "direct" {
  try {
    const raw = typeof window !== "undefined" ? window.localStorage.getItem(MCP_CONTAINMENT_KEY) : null;
    if (raw === "podman" || raw === "docker" || raw === "vm" || raw === "direct") return raw;
  } catch {
    // ignore
  }
  return "bubblewrap";
}

export function setMcpContainmentBackend(backend: "bubblewrap" | "podman" | "docker" | "vm" | "direct"): void {
  try {
    if (typeof window !== "undefined") {
      window.localStorage.setItem(MCP_CONTAINMENT_KEY, backend);
    }
  } catch {
    // ignore
  }
}
