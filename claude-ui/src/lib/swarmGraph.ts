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
/**
 * Node roles (NXLLM N4, 2026-12-08). Plain nodes (no kind) are drawing-only, as before.
 * - `router`: the entry point; names the shared `.gguf` model the run uses.
 * - `cluster`: a pipeline split; its outgoing edges to `peer` nodes give the number of remote stages.
 * - `peer`: one remote stage slot (the runtime picks the actual peers; the graph never holds addresses).
 */
export type SwarmNodeKind = "router" | "cluster" | "peer";
export interface SwarmNode {
  id: NodeId;
  label: string;
  // optional styling info for future UI
  color?: string;
  kind?: SwarmNodeKind;
  /** Router nodes only: plain `.gguf` file name in the models folder (checked again by the runtime). */
  model?: string;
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
      // SECURITY: unknown kinds are dropped so an imported graph cannot invent node roles (CWE-20).
      const kinds = new Set(["router", "cluster", "peer"]);
      const nodes = (obj.nodes as SwarmNode[]).map((n) =>
        n && typeof n === "object" && n.kind !== undefined && !kinds.has(n.kind) ? { ...n, kind: undefined } : n,
      );
      return { nodes, edges: obj.edges } as SwarmGraph;
    }
  } catch (e) {
    // fallthrough
  }
  return emptyGraph;
}

/** What a graph compiles to: the split-run settings the swarm route takes (`swarmGenerate`). */
export interface SwarmGraphRun {
  model: string;
  stages: number;
}

/**
 * Compiles a graph whose router node feeds one cluster node into a split-run plan, so the graph editor drives the
 * swarm directly (NXLLM N4). Rules: exactly one router, with a model; the router has exactly one edge, to a cluster;
 * the cluster's edges go to 1 to 4 peer nodes (one per remote stage, the runtime's limit); no cycles.
 * Returns `{ run }` or `{ problem }` (a plain sentence for the window).
 *
 * Security: only a stage count and a model file name leave the graph; the model name gets the same allow-list as
 * the runtime (no folders, no leading dot, `.gguf`: CWE-22) and the runtime checks again. Peer nodes never carry
 * addresses, so an imported graph cannot steer traffic to a host of its choosing (CWE-918).
 */
export function compileSwarmRun(g: SwarmGraph): { run: SwarmGraphRun } | { problem: string } {
  const routers = g.nodes.filter((n) => n.kind === "router");
  if (routers.length !== 1) return { problem: "Add exactly one router node." };
  const router = routers[0];
  const model = (router.model ?? "").trim();
  if (!model || model.length > 200 || /[\\/]/.test(model) || model.startsWith(".") || !model.endsWith(".gguf"))
    return { problem: "Give the router a .gguf model file name from your models folder (no folders)." };
  if (!isAcyclic(g)) return { problem: "The graph contains a cycle; a swarm schedule needs a DAG." };
  const byId = new Map(g.nodes.map((n) => [n.id, n] as const));
  const out = g.edges.filter((e) => e.from === router.id);
  if (out.length !== 1 || byId.get(out[0].to)?.kind !== "cluster") return { problem: "Connect the router to one cluster node." };
  const cluster = out[0].to;
  const peers = new Set(g.edges.filter((e) => e.from === cluster && byId.get(e.to)?.kind === "peer").map((e) => e.to));
  if (peers.size < 1 || peers.size > 4) return { problem: "Connect the cluster to 1 to 4 peer nodes (one per remote stage)." };
  return { run: { model, stages: peers.size } };
}
