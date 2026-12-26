/**
 * File: claude-ui/src/layout/nav.ts
 * Purpose: The sidebar's navigation model (order, groups, icons, shortcut numbers) shared by the sidebar, the
 *          command palette and keyboard shortcuts. Capability badges mark views whose backing service is
 *          experimental, following the plan's honest-status rule (plan section 5.3).
 */

import type { IconName } from "../components/Icon";
import type { ViewId } from "../lib/store";

export interface NavItem {
  id: ViewId;
  label: string;
  icon: IconName;
  group: "Work" | "Engine" | "App";
  description: string;
  badge?: "Experimental" | "Planned";
}

export const NAV: NavItem[] = [
  { id: "home", label: "Home", icon: "home", group: "Work", description: "Services, savings and getting started" },
  { id: "chat", label: "Chat", icon: "chat", group: "Work", description: "Talk to models through the NEXUS proxy" },
  { id: "models", label: "Models", icon: "cube", group: "Work", description: "Installed, local files, downloads and conversion" },
  { id: "develop", label: "Develop", icon: "layers", group: "Work", description: "Projects, threads, subagents, brainstorm, research, goals, roadmap, checks and credits", badge: "Experimental" },
  { id: "studio", label: "Studio", icon: "sparkles", group: "Work", description: "Make pictures, clips, music and speech with the native runtime", badge: "Experimental" },
  { id: "tools", label: "Tools", icon: "wrench", group: "Engine", description: "ToolCards, routing, toolkits and the MCP gateway" },
  { id: "workflows", label: "Workflows", icon: "flow", group: "Engine", description: "Multi-step tool runs" },
  { id: "memory", label: "Memory", icon: "memory", group: "Engine", description: "Memories, failures, Airlock artifacts and storage" },
  { id: "runtime", label: "Runtime", icon: "cpu", group: "Engine", description: "Native .nexus/.nxm runtime controls", badge: "Experimental" },
  { id: "api", label: "API", icon: "terminal", group: "Engine", description: "Try allowed proxy and runtime requests and copy them as curl" },
  { id: "connections", label: "Connections", icon: "link", group: "Engine", description: "P2P-AI gateways, OpenAI-compatible providers and the node helper" },
  { id: "activity", label: "Activity", icon: "activity", group: "App", description: "Audit log and service events" },
  { id: "help", label: "Help", icon: "book", group: "App", description: "Guides, shortcuts and client setup" },
  { id: "settings", label: "Settings", icon: "settings", group: "App", description: "Services, privacy, keys and appearance" },
  { id: "router", label: "Router", icon: "graph", group: "Engine", description: "9router‑style local runtime routing", badge: "Experimental" },
  { id: "router9", label: "9router", icon: "flow", group: "Engine", description: "9router port: combos, fallback, round robin, smart switch and fusion for Claude Code, Hermes and others", badge: "Experimental" },
  { id: "omniroute", label: "OmniRoute", icon: "graph", group: "Engine", description: "Plan for comparing the NEXUS proxy, 9router and OmniRoute. Nothing has been measured yet, and OmniRoute is not connected", badge: "Experimental" },
  { id: "swarm", label: "Swarm & Graph", icon: "layers", group: "Engine", description: "Visual slicing‑swarm editor", badge: "Experimental" },
  { id: "fourth", label: "Fourth mode", icon: "zap", group: "Engine", description: "Dynamic slicing & auto‑slice control", badge: "Experimental" },
  { id: "artex", label: "Agent security", icon: "shield", group: "Engine", description: "ARTEX: run your own authorized pentest engagements and read findings, with guardrails", badge: "Experimental" },
  { id: "ide", label: "IDE / ADE", icon: "terminal", group: "Work", description: "Choose the IDE that NEXUS opens, share a project with it, and connect it to your workspaces", badge: "Experimental" },
  { id: "research", label: "Research", icon: "sparkles", group: "Engine", description: "Cogentic-style prove/verify proof-discovery sessions", badge: "Experimental" },
];

export function navItem(id: ViewId): NavItem {
  return NAV.find((n) => n.id === id) ?? NAV[0];
}

/** Keyboard shortcuts shown in the shortcuts dialog and on the Help page (plan section 5.2). */
export const SHORTCUTS: [string, string][] = [
  ["Ctrl/⌘ K", "Search and commands"],
  ["Ctrl/⌘ N", "New chat"],
  ["Ctrl/⌘ 1 … 9", "Go to a sidebar item"],
  ["Ctrl/⌘ ,", "Settings"],
  ["Ctrl/⌘ B", "Collapse the sidebar"],
  ["Enter / Shift+Enter", "Send / new line"],
  ["Esc", "Stop a reply, close a dialog"],
  ["?", "This list"],
];
