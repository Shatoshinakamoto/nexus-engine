/**
 * File: claude-ui/src/lib/nexusRouter.ts
 * Purpose: Builds the Router topology (4 tiers) from live data: the supervised services (tier 1), the decision
 *          plane and slicer (tiers 2-3, fixed architecture), and the models the runtime reports (tier 4).
 *          Pure function, no network.
 */
import type { BinaryInfo } from "./binaries";

export interface RouterNode {
  id: string;
  label: string;
  tier: 1 | 2 | 3 | 4;
  /** Healthy / degraded marker for tier-1 service nodes. */
  state?: BinaryInfo["state"];
  badge?: "Experimental";
}
export interface RouterEdge {
  from: string;
  to: string;
}
export interface RouterTopology {
  nodes: RouterNode[];
  edges: RouterEdge[];
}

const MAX_MODEL_NODES = 12;

export function generateTopology(binaries: BinaryInfo[], modelNames: string[]): RouterTopology {
  const nodes: RouterNode[] = [];
  const edges: RouterEdge[] = [];
  for (const b of binaries.filter((x) => x.id !== "ollama")) nodes.push({ id: `svc-${b.id}`, label: b.name, tier: 1, state: b.state });
  nodes.push({ id: "decision", label: "System-1 decision", tier: 2, badge: "Experimental" });
  nodes.push({ id: "slicer", label: "Auto-dynamic slicer", tier: 3 });
  modelNames.slice(0, MAX_MODEL_NODES).forEach((m, i) => nodes.push({ id: `model-${i}`, label: m, tier: 4 }));
  for (const n of nodes.filter((x) => x.tier === 1)) edges.push({ from: n.id, to: "decision" });
  edges.push({ from: "decision", to: "slicer" });
  for (const n of nodes.filter((x) => x.tier === 4)) edges.push({ from: "slicer", to: n.id });
  return { nodes, edges };
}
