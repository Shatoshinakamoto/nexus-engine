// src/lib/nexusRouter.ts
/**
 * Minimal pure‑TS implementation of the 9router‑style routing engine used by the Router UI.
 * It does not perform any network calls – it only synthesises static topology data
 * based on the models currently available from the runtime proxy.  The UI can then
 * render this data as an SVG diagram.
 */
import { getBinaryInfo } from "./binaries";

export interface RouterNode {
  id: string;
  label: string;
  /** Tier of the node – used for colour‑coding in the SVG */
  tier: 1 | 2 | 3 | 4;
  /** Optional badge (e.g. Experimental) */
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

/**
 * Generate a static topology representing the 4‑tier pipeline.
 * For a real implementation we would query `bridge.runtime.call("models")`
 * and `bridge.proxy.call("metricsTokens")`, but for the placeholder we
 * synthesize a small graph that includes the bundled binaries as Tier‑1
 * adapters, the System‑1 decision plane (Tier‑2), the slicer/offloader (Tier‑3),
 * and the actual runtime payload models (Tier‑4).
 */
export function generateTopology(): RouterTopology {
  const nodes: RouterNode[] = [];
  const edges: RouterEdge[] = [];

  // Tier‑1: Adaptive Middleware / Binaries
  const binaryNames = ["nexus-proxy", "nexus-runtime", "nexus-gateway"] as const;
  binaryNames.forEach((name, idx) => {
    const info = getBinaryInfo(name);
    if (!info) return;
    const id = `bin-${idx}`;
    nodes.push({ id, label: info.name, tier: 1 });
  });

  // Tier‑2: System‑1 Decision Plane (hard‑coded placeholder)
  const decisionId = "decision";
  nodes.push({ id: decisionId, label: "System‑1 Decision", tier: 2, badge: "Experimental" });

  // Tier‑3: Auto‑Dynamic Slicer / Offloader
  const slicerId = "slicer";
  nodes.push({ id: slicerId, label: "Auto‑Dynamic Slicer", tier: 3 });

  // Tier‑4: Example runtime models (static placeholder)
  const modelIds = ["llama3.2:1b", "phi-2", "stable-diffusion-v1"];
  modelIds.forEach((model, idx) => {
    const id = `model-${idx}`;
    nodes.push({ id, label: model, tier: 4 });
  });

  // Connect tiers
  // binary -> decision
  nodes.filter((n) => n.tier === 1).forEach((n) => edges.push({ from: n.id, to: decisionId }));
  // decision -> slicer
  edges.push({ from: decisionId, to: slicerId });
  // slicer -> each model
  nodes.filter((n) => n.tier === 4).forEach((n) => edges.push({ from: slicerId, to: n.id }));

  return { nodes, edges };
}
