/**
 * File: deprecated/desktop-electron/src/lib/graph.js
 * Purpose: Pure model of the node graph the Graph page edits — model sources,
 *          MoE routers, cluster shards, conversion stages and runtime sinks.
 *          Every operation returns a new graph, so the renderer can undo/redo by
 *          keeping references.
 * Scope: F-31 (Desktop Command Center) - docs/features/desktop-app.md
 */

'use strict';

const SCHEMA_VERSION = 1;

/**
 * Node catalogue. `fields` drives the generated form controls in the UI:
 *  - range     → slider with min/max/step + unit
 *  - select    → dropdown
 *  - checkbox  → toggle
 *  - number    → numeric input
 *  - text      → text input
 */
const NODE_TYPES = {
  source: {
    label: 'Model source',
    accent: 'teal',
    inputs: 0,
    outputs: 1,
    fields: {
      model: { type: 'text', label: 'Model', required: true, placeholder: 'llama3.2:3b' },
      format: { type: 'select', label: 'Format', options: ['gguf', 'safetensors', 'pytorch', 'onnx', 'numpy', 'raw', 'nexus-ternary', 'nxm-v2'], default: 'gguf' },
    },
  },
  router: {
    label: 'MoE router',
    accent: 'violet',
    inputs: 1,
    outputs: 1,
    fields: {
      experts: { type: 'range', label: 'Experts', min: 2, max: 64, step: 1, default: 8 },
      topK: { type: 'range', label: 'Active experts (top-k)', min: 1, max: 16, step: 1, default: 2 },
      temperature: { type: 'range', label: 'Routing temperature', min: 0, max: 2, step: 0.05, default: 1 },
      capacityFactor: { type: 'range', label: 'Capacity factor', min: 0.5, max: 4, step: 0.1, default: 1.25 },
      balanceLoss: { type: 'checkbox', label: 'Load-balancing auxiliary loss', default: true },
    },
  },
  cluster: {
    label: 'Cluster shard',
    accent: 'blue',
    inputs: 1,
    outputs: 1,
    fields: {
      nodes: { type: 'range', label: 'Nodes', min: 1, max: 64, step: 1, default: 1 },
      strategy: { type: 'select', label: 'Partition strategy', options: ['tensor', 'pipeline', 'data'], default: 'tensor' },
      vramBudget: { type: 'range', label: 'VRAM per node (GB)', min: 1, max: 128, step: 1, default: 8 },
      offload: { type: 'checkbox', label: 'Allow RAM offload', default: true },
    },
  },
  convert: {
    label: 'Convert to NEXUS',
    accent: 'violet',
    inputs: 1,
    outputs: 1,
    fields: {
      target: { type: 'select', label: 'Target', options: ['nexus-ternary', 'nexus-gguf'], default: 'nexus-ternary' },
      // NOT WIRED (UNX-GAP-21 / UNX-DOC-12): no desktop code passes this field to
      // any compiler call, and the converter has no calibration data path. The
      // label must be either removed or wired in the desktop redesign (UNX-DSK-08).
      calibration: { type: 'select', label: 'Calibration (planned, not wired)', options: ['none', 'svd', 'absmean', 'absmean+svd'], default: 'absmean+svd' },
      keepOriginal: { type: 'checkbox', label: 'Keep the source file', default: true },
    },
  },
  runtime: {
    label: 'Runtime',
    accent: 'teal',
    inputs: 1,
    outputs: 1,
    fields: {
      backend: { type: 'select', label: 'Backend', options: ['auto', 'cpu', 'simd', 'wgpu'], default: 'auto' },
      contextTokens: { type: 'range', label: 'Context tokens', min: 512, max: 131072, step: 512, default: 8192 },
      kvCache: { type: 'select', label: 'KV cache', options: ['f16', 'q8', 'q4'], default: 'q8' },
      speculative: { type: 'checkbox', label: 'Speculative decoding', default: false },
    },
  },
  sink: {
    label: 'OpenAI-compatible endpoint',
    accent: 'teal',
    inputs: 1,
    outputs: 0,
    fields: {
      port: { type: 'number', label: 'Port', min: 1, max: 65535, integer: true, default: 11435 },  // low ports are allowed but flagged
      stream: { type: 'checkbox', label: 'Stream SSE responses', default: true },
    },
  },
};

const FIELD_TYPES = new Set(['text', 'select', 'checkbox', 'number', 'range']);

function defaultsFor(type) {
  const spec = NODE_TYPES[type];
  if (!spec) throw new Error(`Unknown node type: ${String(type)}`);
  const params = {};
  for (const [key, field] of Object.entries(spec.fields)) {
    if (Object.hasOwn(field, 'default')) params[key] = field.default;
    else if (field.type === 'text') params[key] = '';
    else if (field.type === 'select') params[key] = field.options[0];
    else if (field.type === 'checkbox') params[key] = false;
    else params[key] = 0;
  }
  return params;
}

function createGraph(name = 'untitled-swarm') {
  return { version: SCHEMA_VERSION, name, nodes: [], edges: [], nextId: 1, nextEdgeId: 1 };
}

function clone(graph) {
  return {
    version: graph.version,
    name: graph.name,
    nextId: graph.nextId,
    nextEdgeId: graph.nextEdgeId || (graph.edges.length + 1),
    nodes: graph.nodes.map((n) => ({ ...n, params: { ...n.params } })),
    edges: graph.edges.map((e) => ({ ...e })),
  };
}

function getNode(graph, id) {
  return graph.nodes.find((n) => n.id === id) || null;
}

function addNode(graph, type, params = {}, position) {
  const spec = NODE_TYPES[type];
  if (!spec) throw new Error(`Unknown node type: ${String(type)}`);
  const next = clone(graph);
  const slot = Math.max(0, next.nextId - 1);
  const id = `n${next.nextId}`;
  next.nextId += 1;
  const merged = { ...defaultsFor(type), ...sanitizeParams(type, params) };
  next.nodes.push({
    id,
    type,
    label: spec.label,
    params: merged,
    position: position || { x: 40 + (slot % 4) * 220, y: 40 + Math.floor(slot / 4) * 150 },
  });
  return next;
}

function sanitizeParams(type, params) {
  const spec = NODE_TYPES[type];
  if (!spec) return {};
  const out = {};
  for (const [key, value] of Object.entries(params || {})) {
    const field = spec.fields[key];
    if (!field || !FIELD_TYPES.has(field.type)) continue;
    if (field.type === 'range' || field.type === 'number') {
      const num = Number(value);
      if (!Number.isFinite(num)) continue;
      const min = field.min ?? -Infinity;
      const max = field.max ?? Infinity;
      const clamped = Math.min(Math.max(num, min), max);
      out[key] = field.integer ? Math.round(clamped) : clamped;
    } else if (field.type === 'checkbox') {
      out[key] = Boolean(value);
    } else if (field.type === 'select') {
      if (field.options.includes(value)) out[key] = value;
    } else {
      out[key] = String(value);
    }
  }
  return out;
}

function updateNode(graph, id, patch) {
  const node = getNode(graph, id);
  if (!node) throw new Error(`Unknown node: ${id}`);
  const next = clone(graph);
  const target = next.nodes.find((n) => n.id === id);
  target.params = { ...target.params, ...sanitizeParams(node.type, patch) };
  if (typeof patch.label === 'string' && patch.label.trim()) target.label = patch.label.trim();
  if (patch.position && Number.isFinite(patch.position.x) && Number.isFinite(patch.position.y)) {
    target.position = { x: patch.position.x, y: patch.position.y };
  }
  return next;
}

function removeNode(graph, id) {
  if (!getNode(graph, id)) throw new Error(`Unknown node: ${id}`);
  const next = clone(graph);
  next.nodes = next.nodes.filter((n) => n.id !== id);
  next.edges = next.edges.filter((e) => e.from !== id && e.to !== id);
  return next;
}

function connect(graph, from, to) {
  const source = getNode(graph, from);
  const target = getNode(graph, to);
  if (!source) throw new Error(`Unknown node: ${from}`);
  if (!target) throw new Error(`Unknown node: ${to}`);
  if (from === to) throw new Error('A node cannot connect to itself');
  if (NODE_TYPES[source.type].outputs === 0) throw new Error(`${source.type} has no output port`);
  if (NODE_TYPES[target.type].inputs === 0) throw new Error(`${target.type} has no input port`);
  if (graph.edges.some((e) => e.from === from && e.to === to)) {
    throw new Error('That edge already exists');
  }
  const next = clone(graph);
  const edgeNum = next.nextEdgeId || 1;
  next.nextEdgeId = edgeNum + 1;
  next.edges.push({ id: `e${edgeNum}`, from, to });
  if (topologicalOrder(next).cyclic) {
    throw new Error('That edge would create a cycle');
  }
  return next;
}

function disconnect(graph, edgeId) {
  if (!graph.edges.some((e) => e.id === edgeId)) throw new Error(`Unknown edge: ${edgeId}`);
  const next = clone(graph);
  next.edges = next.edges.filter((e) => e.id !== edgeId);
  return next;
}

function unlinkNode(graph, nodeId) {
  if (!getNode(graph, nodeId)) throw new Error(`Unknown node: ${nodeId}`);
  const next = clone(graph);
  next.edges = next.edges.filter((e) => e.from !== nodeId && e.to !== nodeId);
  return next;
}

/** Kahn's algorithm; returns the evaluation order and whether a cycle exists. */
function topologicalOrder(graph) {
  const indegree = new Map(graph.nodes.map((n) => [n.id, 0]));
  const adjacency = new Map(graph.nodes.map((n) => [n.id, []]));
  for (const edge of graph.edges) {
    if (!indegree.has(edge.from) || !indegree.has(edge.to)) continue;
    adjacency.get(edge.from).push(edge.to);
    indegree.set(edge.to, indegree.get(edge.to) + 1);
  }
  const queue = [...indegree.entries()].filter(([, d]) => d === 0).map(([id]) => id);
  const order = [];
  while (queue.length) {
    const id = queue.shift();
    order.push(id);
    for (const next of adjacency.get(id)) {
      indegree.set(next, indegree.get(next) - 1);
      if (indegree.get(next) === 0) queue.push(next);
    }
  }
  return { order, cyclic: order.length !== graph.nodes.length };
}

/** Structural checks the UI shows as blocker/warning badges. */
function validate(graph) {
  const issues = [];
  const { cyclic, order } = topologicalOrder(graph);
  if (cyclic) issues.push({ level: 'error', code: 'cycle', message: 'The graph contains a cycle' });

  const sources = graph.nodes.filter((n) => n.type === 'source');
  const sinks = graph.nodes.filter((n) => n.type === 'sink');
  const runtimes = graph.nodes.filter((n) => n.type === 'runtime');

  if (sources.length === 0) issues.push({ level: 'error', code: 'no-source', message: 'Add at least one model source' });
  if (sinks.length === 0) issues.push({ level: 'error', code: 'no-sink', message: 'Add an OpenAI-compatible endpoint so clients can connect' });
  if (runtimes.length === 0) issues.push({ level: 'warn', code: 'no-runtime', message: 'No runtime stage: the graph cannot execute' });

  for (const node of graph.nodes) {
    const spec = NODE_TYPES[node.type];
    const incoming = graph.edges.filter((e) => e.to === node.id).length;
    const outgoing = graph.edges.filter((e) => e.from === node.id).length;
    if (incoming < spec.inputs) {
      issues.push({ level: 'error', code: 'unconnected-input', nodeId: node.id, message: `${node.label} has no input` });
    }
    if (outgoing < spec.outputs) {
      issues.push({ level: 'error', code: 'unconnected-output', nodeId: node.id, message: `${node.label} has no output` });
    }
    if (node.type === 'source' && !String(node.params.model || '').trim()) {
      issues.push({ level: 'error', code: 'missing-model', nodeId: node.id, message: 'Source has no model reference' });
    }
    if (node.type === 'router' && node.params.topK > node.params.experts) {
      issues.push({ level: 'error', code: 'topk-exceeds-experts', nodeId: node.id, message: 'top-k cannot exceed the expert count' });
    }
    if (node.type === 'sink' && node.params.port < 1024) {
      issues.push({ level: 'warn', code: 'privileged-port', nodeId: node.id, message: 'Ports below 1024 need elevated privileges' });
    }
  }

  const ports = graph.nodes.filter((n) => n.type === 'sink').map((n) => n.params.port);
  if (new Set(ports).size !== ports.length) {
    issues.push({ level: 'error', code: 'duplicate-port', message: 'Two endpoints share the same port' });
  }

  return {
    ok: !issues.some((i) => i.level === 'error'),
    issues,
    order,
    stats: {
      nodes: graph.nodes.length,
      edges: graph.edges.length,
      byType: graph.nodes.reduce((acc, n) => ({ ...acc, [n.type]: (acc[n.type] || 0) + 1 }), {}),
    },
  };
}

function serialize(graph) {
  return JSON.stringify({ version: SCHEMA_VERSION, name: graph.name, nodes: graph.nodes, edges: graph.edges }, null, 2);
}

function deserialize(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new Error(`Invalid graph JSON: ${error.message}`);
  }
  if (!parsed || !Array.isArray(parsed.nodes) || !Array.isArray(parsed.edges)) {
    throw new Error('Invalid graph: expected nodes[] and edges[]');
  }
  const graph = {
    version: Number(parsed.version) || SCHEMA_VERSION,
    name: typeof parsed.name === 'string' && parsed.name ? parsed.name : 'imported-swarm',
    nodes: [],
    edges: [],
    nextId: 1,
    nextEdgeId: 1,
  };
  let maxId = 0;
  let maxEdgeId = 0;
  for (const raw of parsed.nodes) {
    if (!raw || !Object.hasOwn(NODE_TYPES, raw.type)) throw new Error(`Invalid graph: unknown node type ${raw && raw.type}`);
    const id = typeof raw.id === 'string' && raw.id ? raw.id : `n${maxId + 1}`;
    const numeric = Number(String(id).replace(/^n/, ''));
    if (Number.isFinite(numeric)) maxId = Math.max(maxId, numeric);
    graph.nodes.push({
      id,
      type: raw.type,
      label: raw.label || NODE_TYPES[raw.type].label,
      params: { ...defaultsFor(raw.type), ...sanitizeParams(raw.type, raw.params) },
      position: {
        x: Number(raw.position && raw.position.x) || 40,
        y: Number(raw.position && raw.position.y) || 40,
      },
    });
  }
  const ids = new Set(graph.nodes.map((n) => n.id));
  for (const raw of parsed.edges) {
    if (!raw || !ids.has(raw.from) || !ids.has(raw.to)) continue;
    const eid = typeof raw.id === 'string' && raw.id ? raw.id : `e${maxEdgeId + 1}`;
    const numericE = Number(String(eid).replace(/^e/, ''));
    if (Number.isFinite(numericE)) maxEdgeId = Math.max(maxEdgeId, numericE);
    graph.edges.push({ id: eid, from: raw.from, to: raw.to });
  }
  graph.nextId = maxId + 1;
  graph.nextEdgeId = maxEdgeId + 1;
  return graph;
}

module.exports = {
  SCHEMA_VERSION,
  NODE_TYPES,
  defaultsFor,
  createGraph,
  clone,
  getNode,
  addNode,
  updateNode,
  removeNode,
  connect,
  disconnect,
  unlinkNode,
  topologicalOrder,
  validate,
  serialize,
  deserialize,
};
