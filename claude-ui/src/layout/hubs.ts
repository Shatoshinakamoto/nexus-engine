/**
 * File: claude-ui/src/layout/hubs.ts
 * Purpose: app-wide hubs (plan QAH-8, owner request 2026-12-07 "merge views into universal views with sub-panels,
 *          or keep them and also include them as sub-panels"). A hub groups sidebar views that belong together; each
 *          member view shows the hub's strip on top, so the group reads as one view with sub-panels while every
 *          view keeps its own sidebar entry. The "Merged hubs" sidebar preset (lib/layoutPrefs.ts) hides the
 *          non-lead members from the sidebar, for people who want fewer entries; the strip still reaches them.
 * Security: hub members are checked against NAV by a unit test (tests/hubs.test.ts); navigation goes through the
 *           store's allow-listed view ids only (CWE-20). No data is stored here.
 */

import type { ViewId } from "../lib/store";

export interface Hub {
  id: string;
  label: string;
  /** Members in strip order; the first is the lead (kept in the sidebar by the "Merged hubs" preset). */
  members: { view: ViewId; label: string }[];
  why: string;
}

/** The hubs. Each entry: why the views belong together (see the plan's view map, section 3). */
export const HUBS: Hub[] = [
  {
    id: "runtime",
    label: "Runtime & slicing",
    members: [
      { view: "runtime", label: "Runtime" },
      { view: "fourth", label: "Fourth mode" },
      { view: "swarm", label: "Swarm & Graph" },
    ],
    why: "All three control how the native runtime slices and runs a model.",
  },
  {
    id: "routing",
    label: "Routing",
    members: [
      { view: "router", label: "Local router" },
      { view: "router9", label: "9router" },
      { view: "omniroute", label: "OmniRoute & Compare" },
    ],
    why: "Compare and pick which model or provider answers a request.",
  },
  {
    id: "tools",
    label: "Tools & connections",
    members: [
      { view: "tools", label: "Tools" },
      { view: "workflows", label: "Workflows" },
      { view: "connections", label: "Connections" },
      { view: "api", label: "API" },
    ],
    why: "What models can reach: MCP tools, multi-step runs, outside services and the raw API.",
  },
  {
    id: "records",
    label: "Memory & records",
    members: [
      { view: "memory", label: "Memory" },
      { view: "activity", label: "Activity & audit log" },
    ],
    why: "What NEXUS remembers and what it did: memories, artifacts, the audit log and service events.",
  },
  {
    id: "make",
    label: "Make & research",
    members: [
      { view: "studio", label: "Studio" },
      { view: "research", label: "Research" },
    ],
    why: "Long-running creative and research sessions on the native runtime.",
  },
];

/** The hub a view belongs to, if any. */
export function hubOf(view: ViewId): Hub | undefined {
  return HUBS.find((h) => h.members.some((m) => m.view === view));
}

/** Views the "Merged hubs" preset hides from the sidebar: every member that is not a hub's lead. */
export function mergedHidden(): ViewId[] {
  return HUBS.flatMap((h) => h.members.slice(1).map((m) => m.view));
}
