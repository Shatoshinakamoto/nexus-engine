// src/lib/swarmGraph.ts
/**
 * Simple immutable graph utilities for the Swarm & Graph editor.
 * The implementation mirrors the deprecated `graph.js` but is type‑safe.
 * It provides:
 *   - `addNode`, `removeNode`
 *   - `connect`, `disconnect`
 *   - `validate` (detect cycles using Kahn's algorithm)
 *   - `exportJSON` / `importJSON`
 * No side‑effects; the UI can keep the graph object in React state.
 */
export type NodeId = string;
export interface SwarmNode {
  id: NodeId;
  label: string;
  // optional styling info for future UI
  color?: string;
}
export interface SwarmEdge {
  from: NodeId;
  to: NodeId;
}
export interface SwarmGraph {
  nodes: SwarmNode[];
  edges: SwarmEdge[];
}

/** Create an empty graph */
export const emptyGraph: SwarmGraph = { nodes: [], edges: [] };

/** Add a node – returns a new graph */
export function addNode(g: SwarmGraph, node: SwarmNode): SwarmGraph {
  if (g.nodes.some((n) => n.id === node.id)) return g; // id must be unique
  return { nodes: [...g.nodes, node], edges: g.edges };
}

/** Remove a node and any incident edges */
export function removeNode(g: SwarmGraph, nodeId: NodeId): SwarmGraph {
  return {
    nodes: g.nodes.filter((n) => n.id !== nodeId),
    edges: g.edges.filter((e) => e.from !== nodeId && e.to !== nodeId),
  };
}

/** Connect two nodes – adds an edge if it does not already exist */
export function connect(g: SwarmGraph, from: NodeId, to: NodeId): SwarmGraph {
  if (!g.nodes.some((n) => n.id === from) || !g.nodes.some((n) => n.id === to)) return g;
  if (g.edges.some((e) => e.from === from && e.to === to)) return g;
  return { nodes: g.nodes, edges: [...g.edges, { from, to }] };
}

/** Disconnect edge */
export function disconnect(g: SwarmGraph, from: NodeId, to: NodeId): SwarmGraph {
  return { nodes: g.nodes, edges: g.edges.filter((e) => !(e.from === from && e.to === to)) };
}

/** Detect cycles – returns true if the graph is acyclic */
export function isAcyclic(g: SwarmGraph): boolean {
  // Kahn's algorithm
  const indegree: Record<NodeId, number> = {};
  g.nodes.forEach((n) => (indegree[n.id] = 0));
  g.edges.forEach((e) => {
    indegree[e.to] = (indegree[e.to] ?? 0) + 1;
  });
  const queue = g.nodes.filter((n) => indegree[n.id] === 0).map((n) => n.id);
  let visited = 0;
  while (queue.length) {
    const n = queue.shift()!;
    visited++;
    g.edges.filter((e) => e.from === n).forEach((e) => {
      indegree[e.to]--;
      if (indegree[e.to] === 0) queue.push(e.to);
    });
  }
  return visited === g.nodes.length;
}

/** Export to JSON string */
export function exportJSON(g: SwarmGraph): string {
  return JSON.stringify(g, null, 2);
}

/** Import from JSON string – returns empty graph on parse error */
export function importJSON(json: string): SwarmGraph {
  try {
    const obj = JSON.parse(json);
    if (Array.isArray(obj.nodes) && Array.isArray(obj.edges)) {
      return { nodes: obj.nodes, edges: obj.edges } as SwarmGraph;
    }
  } catch (e) {
    // fallthrough
  }
  return emptyGraph;
}
