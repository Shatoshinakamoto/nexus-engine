/**
 * File: claude-ui/src/lib/places.ts
 * Purpose: The tabs inside each screen, as one list (roadmap UIX-10). Search (Ctrl K) and Home use it to open the exact
 *          tab; before, search ended at the sidebar and a tab such as "Browser agent" could only be found by opening
 *          every screen. `tests/places.test.ts` compares the list with the screens, so a new tab cannot be left out.
 * Inputs: ids written in this file. Outputs: the store's `view` and `wantedTabs`.
 * Security: `goTo` opens only a tab that is in the list (allow-list, CWE-20); opening a tab runs nothing.
 */

import { useCallback, useEffect, useState } from "react";
import { getState, navigate, setState, useApp, type ModelsTab, type ViewId } from "./store";

/** A group of tabs. `inside` is the tab of the parent group that shows it (the Model Workshop is a tab of Models). */
export interface TabGroup {
  view: ViewId;
  /** The screen's name as shown before the tab in search. */
  title: string;
  inside?: { area: Area; tab: string };
  tabs: Readonly<Record<string, string>>;
}

export type Area = "models" | "workshop" | "tools" | "workflows" | "memory" | "runtime" | "router9" | "omniroute" | "activity" | "help" | "settings" | "develop" | "studio";

export const PLACES: Readonly<Record<Area, TabGroup>> = {
  models: {
    view: "models",
    title: "Models",
    tabs: { mine: "My Models", loaded: "Loaded", discover: "Discover", installed: "Installed", disk: "On this computer", get: "Get models", verify: "Verify NEXUS files", workshop: "Model Workshop", backends: "Backends & Stores" },
  },
  workshop: {
    view: "models",
    title: "Model Workshop",
    inside: { area: "models", tab: "workshop" },
    tabs: {
      convert: "Convert",
      merge: "Merge (was Fuse)",
      abliterate: "Variant (Abliterate)",
      big: "Big models",
      grow: "Grow",
      train: "Train LoRA",
      passive: "Passive training",
      updates: "Updates (.nxu)",
      compose: "Bundle .nxm",
      provenance: "Provenance & License",
      limits: "Growth limits",
      retrieval: "Retrieval defaults",
      catdb: "Category database",
      nxdb: "NXDB stores",
      knowledge: "Open knowledge",
    },
  },
  develop: { view: "develop", title: "Develop", tabs: { projects: "Projects", chats: "Chat", teams: "Teams · Mission Control", plan: "Plan · Todos · Goals · Roadmap", ideas: "Brainstorm & Research", agents: "Agents & swarm", coordinator: "Coordinator", quality: "Quality · Security · Speed" } },
  tools: {
    view: "tools",
    title: "Tools",
    tabs: { registered: "Registered", route: "Why these tools?", toolkits: "Toolkits", rustyfiles: "RustyFiles MCP", gateway: "Gateway", share: "Share", browser: "Browser agent", decepticon: "Security audit" },
  },
  workflows: {
    view: "workflows",
    title: "Workflows",
    tabs: { build: "Build and run", v1: "Job records", saved: "Saved", templates: "Templates", scheduled: "Scheduled", agents: "My agents", missions: "Missions", macros: "Macros", loop: "Loop Engineering", history: "History" },
  },
  memory: { view: "memory", title: "Memory", tabs: { memories: "Memories", failures: "Failures", artifacts: "Airlock", graph: "Task graph", training: "Training data", storage: "Storage" } },
  runtime: {
    view: "runtime",
    title: "Runtime",
    tabs: {
      overview: "Overview",
      formats: "Model formats",
      tuner: "Device tuner",
      governor: "Governor",
      retrieval: "Retrieval",
      speed: "Speed",
      sessions: "Sessions",
      telemetry: "Live telemetry",
      firing: "Neural firing",
      publish: "Shared skills",
      gpu: "GPU",
      safeguards: "Safeguards",
      diagnostics: "Diagnostics",
      quorums: "Quorums",
      peers: "P2P peers",
      commits: "State commits",
    },
  },
  router9: { view: "router9", title: "9router", tabs: { live: "Live", combos: "Combos", providers: "Providers", pool: "Warm pool & benchmark", clients: "Clients & aliases", settings: "Settings" } },
  omniroute: { view: "omniroute", title: "OmniRoute", tabs: { compare: "Router comparison", results: "Test categories", native: "NEXUS proxy", router9: "9router", omniroute: "OmniRoute" } },
  activity: { view: "activity", title: "Activity", tabs: { audit: "Approvals and changes", running: "Running", output: "Service output" } },
  studio: { view: "studio", title: "Studio", tabs: { create: "Create", gallery: "Gallery" } },
  help: { view: "help", title: "Help", tabs: { guides: "Guides", tutorials: "Interactive tutorials", connect: "Connect a client", shortcuts: "Shortcuts", about: "About" } },
  settings: {
    view: "settings",
    title: "Settings",
    tabs: { services: "Services", models: "Models", chat: "Chat", tuning: "Engine tuning", privacy: "Privacy", extras: "Extra features", keys: "Keys", appearance: "Appearance", backup: "Backup", advanced: "Advanced" },
  },
};

/** True when `tab` is a tab of `area`. SECURITY: own keys only, so "constructor" is not a tab (CWE-1321). */
export function isTab(area: Area, tab: string): boolean {
  return Object.hasOwn(PLACES, area) && Object.hasOwn(PLACES[area].tabs, tab);
}

/**
 * Opens a screen on one of its tabs, with the parent tab when the tab sits inside another. A tab that is not in the
 * list is left out, and the screen opens as it was.
 */
export function goTo(area: Area, tab: string): void {
  const place = PLACES[area];
  if (isTab(area, tab)) {
    const wanted: Record<string, string> = { ...getState().wantedTabs, [area]: tab };
    if (place.inside) wanted[place.inside.area] = place.inside.tab;
    setState({ wantedTabs: wanted });
  }
  // The Models screen keeps its tab in the store (it stays where it was left), so the tab goes there.
  const { models, ...others } = getState().wantedTabs;
  if (models !== undefined && isTab("models", models)) setState({ modelsTab: models as ModelsTab, wantedTabs: others });
  navigate(place.view);
}

/**
 * `useState` for a screen's tab that also follows `goTo`, both when the screen opens and while it is open.
 * @param area Which group of tabs this is. @param first The tab shown when nothing was asked for.
 */
export function useTab<T extends string>(area: Area, first: T): [T, (tab: T) => void] {
  const wanted = useApp((s) => s.wantedTabs[area]);
  const [tab, setTab] = useState<T>(() => (wanted !== undefined && isTab(area, wanted) ? (wanted as T) : first));
  useEffect(() => {
    if (wanted === undefined) return;
    if (isTab(area, wanted)) setTab(wanted as T);
    // Asked for once: opening the screen again later starts where it always did.
    const { [area]: _done, ...rest } = getState().wantedTabs;
    setState({ wantedTabs: rest });
  }, [area, wanted]);
  return [tab, useCallback((t: T) => setTab(t), [])];
}
