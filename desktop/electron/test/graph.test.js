/**
 * File: test/graph.test.js
 * Purpose: Node-graph editing model: defaults, sanitisation, edge rules, cycle
 *          detection, validation and round-trip serialisation.
 * Scope: F-31 (Swarm topology editor) - docs/features/desktop-app.md
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const graphLib = require('../src/lib/graph.js');
const {
  NODE_TYPES,
  addNode,
  connect,
  createGraph,
  deserialize,
  disconnect,
  removeNode,
  serialize,
  topologicalOrder,
  updateNode,
  validate,
} = graphLib;

function pipeline({ experts = 8, topK = 2 } = {}) {
  let g = createGraph('test-swarm');
  g = addNode(g, 'source', { model: 'llama3.2:3b', format: 'gguf' });
  g = addNode(g, 'router', { experts, topK });
  g = addNode(g, 'runtime', { backend: 'simd' });
  g = addNode(g, 'sink', { port: 11435 });
  g = connect(g, 'n1', 'n2');
  g = connect(g, 'n2', 'n3');
  g = connect(g, 'n3', 'n4');
  return g;
}

test('node catalogue drives defaults for every field type', () => {
  assert.equal(NODE_TYPES.router.fields.experts.type, 'range');
  assert.equal(NODE_TYPES.router.fields.balanceLoss.type, 'checkbox');
  assert.equal(NODE_TYPES.cluster.fields.strategy.type, 'select');

  let g = addNode(createGraph(), 'router');
  const params = g.nodes[0].params;
  assert.equal(params.experts, 8);
  assert.equal(params.topK, 2);
  assert.equal(params.balanceLoss, true);
  assert.equal(params.capacityFactor, 1.25);
});

test('params are clamped, coerced and stripped of unknown keys', () => {
  let g = addNode(createGraph(), 'router', {
    experts: 999,
    topK: -5,
    temperature: '0.5',
    balanceLoss: 'yes',
    evil: 'drop me',
  });
  const p = g.nodes[0].params;
  assert.equal(p.experts, 64, 'clamped to max');
  assert.equal(p.topK, 1, 'clamped to min');
  assert.equal(p.temperature, 0.5, 'numeric strings parse');
  assert.equal(p.balanceLoss, true);
  assert.equal('evil' in p, false);
});

test('updateNode patches params and rejects unknown nodes', () => {
  let g = pipeline();
  g = updateNode(g, 'n2', { experts: 16, topK: 4, label: 'Wide MoE' });
  const router = g.nodes.find((n) => n.id === 'n2');
  assert.equal(router.params.experts, 16);
  assert.equal(router.params.topK, 4);
  assert.equal(router.label, 'Wide MoE');
  assert.throws(() => updateNode(g, 'n99', {}), /Unknown node/);
});

test('graphs are immutable: operations return copies', () => {
  const g1 = pipeline();
  const g2 = updateNode(g1, 'n2', { experts: 32 });
  assert.equal(g1.nodes.find((n) => n.id === 'n2').params.experts, 8);
  assert.equal(g2.nodes.find((n) => n.id === 'n2').params.experts, 32);
});

test('edge rules: no self links, no duplicates, no cycles, ports must exist', () => {
  let g = pipeline();
  assert.throws(() => connect(g, 'n1', 'n1'), /cannot connect to itself/);
  assert.throws(() => connect(g, 'n1', 'n2'), /already exists/);
  assert.throws(() => connect(g, 'n3', 'n1'), /no input port/, 'the source cannot accept an input');
  assert.throws(() => connect(g, 'n3', 'n2'), /cycle/, 'wiring back into the router closes a loop');
  assert.throws(() => connect(g, 'n4', 'n1'), /no output port/, 'the sink has no output');
  assert.throws(() => connect(g, 'n1', 'n99'), /Unknown node/);

  // a second sink fed straight from the source is legal (no cycle, both ports free)
  g = addNode(g, 'sink', { port: 11436 });
  const twoSinks = connect(g, 'n1', 'n5');
  assert.equal(twoSinks.edges.length, 4);
});

test('removing a node removes its edges', () => {
  const g = removeNode(pipeline(), 'n3');
  assert.equal(g.nodes.length, 3);
  assert.deepEqual(g.edges.map((e) => `${e.from}->${e.to}`), ['n1->n2']);
  assert.throws(() => removeNode(g, 'n3'), /Unknown node/);
});

test('topological order follows the pipeline', () => {
  const { order, cyclic } = topologicalOrder(pipeline());
  assert.equal(cyclic, false);
  assert.deepEqual(order, ['n1', 'n2', 'n3', 'n4']);
});

test('validation flags missing pieces and returns warnings separately', () => {
  const empty = validate(createGraph());
  assert.equal(empty.ok, false);
  assert.deepEqual(empty.issues.map((i) => i.code).sort(), ['no-runtime', 'no-sink', 'no-source']);

  const bad = validate(pipeline({ experts: 4, topK: 8 }));
  assert.equal(bad.ok, false);
  assert.ok(bad.issues.some((i) => i.code === 'topk-exceeds-experts'));

  const good = validate(pipeline());
  assert.equal(good.ok, true, JSON.stringify(good.issues));
  assert.deepEqual(good.issues, []);
  assert.equal(good.stats.nodes, 4);
  assert.deepEqual(good.stats.byType, { source: 1, router: 1, runtime: 1, sink: 1 });
});

test('a privileged port and duplicate ports are detected', () => {
  let g = addNode(createGraph(), 'sink', { port: 80 });
  assert.ok(validate(g).issues.some((i) => i.code === 'privileged-port'));

  let dup = pipeline();
  dup = addNode(dup, 'sink', { port: 11435 });
  assert.ok(validate(dup).issues.some((i) => i.code === 'duplicate-port'));
});

test('serialise/deserialise round-trips and rebuilds ids', () => {
  const g = pipeline();
  const text = serialize(g);
  const back = deserialize(text);
  assert.equal(back.name, 'test-swarm');
  assert.equal(back.nodes.length, 4);
  assert.deepEqual(back.edges.map((e) => e.id).sort(), g.edges.map((e) => e.id).sort());

  // nextId must continue after the highest existing id
  const grown = addNode(back, 'cluster');
  assert.equal(grown.nodes.at(-1).id, 'n5');
});

test('deserialize rejects junk and repairs partial input', () => {
  assert.throws(() => deserialize('not json'), /Invalid graph JSON/);
  assert.throws(() => deserialize('{"nodes":[]}'), /expected nodes\[\] and edges\[\]/);
  assert.throws(() => deserialize('{"nodes":[{"type":"wat"}],"edges":[]}'), /unknown node type/);

  const repaired = deserialize(
    JSON.stringify({
      nodes: [{ id: 'n1', type: 'source' }, { type: 'sink' }],
      edges: [{ from: 'n1', to: 'ghost' }, { from: 'n1', to: 'n2' }],
    }),
  );
  assert.equal(repaired.nodes.length, 2);
  assert.equal(repaired.edges.length, 1, 'dangling edges are dropped');
  assert.equal(repaired.nodes[0].params.format, 'gguf', 'defaults are restored');
});

test('disconnect removes exactly one edge', () => {
  const g = pipeline();
  const edge = g.edges[1];
  const trimmed = disconnect(g, edge.id);
  assert.equal(trimmed.edges.length, 2);
  assert.throws(() => disconnect(trimmed, edge.id), /Unknown edge/);
});

test('unlinkNode removes all edges incident to a node, nextEdgeId stays monotonic, ports round to integers, and nxm-v2/raw source formats work', () => {
  let g = addNode(createGraph(), 'source', { model: '600b.nxm', format: 'nxm-v2' });
  g = addNode(g, 'router', {});
  g = addNode(g, 'runtime', {});
  g = addNode(g, 'sink', { port: 11435.7 });
  assert.equal(g.nodes[0].params.format, 'nxm-v2');
  assert.equal(g.nodes[3].params.port, 11436);

  g = connect(g, 'n1', 'n2');
  g = connect(g, 'n2', 'n3');
  g = connect(g, 'n3', 'n4');
  g = disconnect(g, 'e1');
  g = connect(g, 'n1', 'n2');
  assert.equal(g.edges.at(-1).id, 'e4', 'edge IDs must remain strictly monotonic');

  const unlinked = graphLib.unlinkNode(g, 'n2');
  assert.equal(unlinked.edges.length, 1);
  assert.equal(unlinked.edges[0].from, 'n3');
  assert.throws(() => graphLib.unlinkNode(unlinked, 'missing'), /Unknown node/);
});
