/**
 * File: test/graph-session.test.js
 * Purpose: The authoritative editor session: operation dispatch, snapshots,
 *          error reporting, rename/reset, and JSON persistence.
 * Scope: F-21 (Desktop Command Center) - docs/features/desktop-app.md
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { createGraphSession } = require('../src/lib/graph-session.js');

function session(filePath = null) {
  return createGraphSession({ filePath });
}

test('an empty session exposes the node catalogue and validation', () => {
  const snap = session().snapshot();
  assert.equal(snap.graph.nodes.length, 0);
  assert.equal(snap.validation.ok, false);
  assert.deepEqual(snap.validation.issues.map((i) => i.code), ['no-source', 'no-sink', 'no-runtime']);
  assert.ok(snap.nodeTypes.router.fields.experts, 'slider metadata reaches the renderer');
});

test('apply() dispatches every supported operation', () => {
  const s = session();
  const add = (type, params) => s.apply({ kind: 'add', type, params });
  add('source', { model: 'llama3.2:3b' });
  add('router', { experts: 8, topK: 2 });
  add('runtime', { backend: 'simd' });
  add('sink', { port: 11435 });

  assert.equal(s.apply({ kind: 'connect', from: 'n1', to: 'n2' }).ok, true);
  s.apply({ kind: 'connect', from: 'n2', to: 'n3' });
  s.apply({ kind: 'connect', from: 'n3', to: 'n4' });

  const updated = s.apply({ kind: 'update', id: 'n2', patch: { experts: 16, topK: 4 } });
  assert.equal(updated.graph.nodes.find((n) => n.id === 'n2').params.experts, 16);
  assert.equal(updated.validation.ok, true, JSON.stringify(updated.validation.issues));

  const renamed = s.apply({ kind: 'rename', name: '  edge-swarm  ' });
  assert.equal(renamed.graph.name, 'edge-swarm');

  const trimmed = s.apply({ kind: 'remove', id: 'n4' });
  assert.equal(trimmed.graph.nodes.length, 3);
  assert.equal(trimmed.validation.issues.some((i) => i.code === 'unconnected-output'), true);

  const reset = s.apply({ kind: 'reset', name: 'fresh' });
  assert.equal(reset.graph.nodes.length, 0);
  assert.equal(reset.graph.name, 'fresh');
});

test('errors are reported without losing the current graph', () => {
  const s = session();
  s.apply({ kind: 'add', type: 'source', params: { model: 'a' } });
  const before = s.snapshot().graph;

  const bad = s.apply({ kind: 'add', type: 'quantum' });
  assert.equal(bad.ok, false);
  assert.match(bad.error, /Unknown node type/);
  assert.deepEqual(bad.graph, before);

  assert.equal(s.apply({ kind: 'nope' }).ok, false);
  assert.equal(s.apply(null).ok, false);
  assert.equal(s.apply({ kind: 'rename', name: '' }).ok, false);
});

test('graph JSON persists and reloads from disk', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-graph-'));
  const file = path.join(dir, 'nested', 'swarm.json');
  const s = session(file);
  s.apply({ kind: 'add', type: 'source', params: { model: 'llama3.2:3b' } });
  s.apply({ kind: 'rename', name: 'persisted' });

  assert.equal(fs.existsSync(file), true, 'save happens on every successful operation');
  const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(saved.name, 'persisted');
  assert.equal(saved.nodes.length, 1);

  const reopened = session(file).reload();
  assert.equal(reopened.graph.name, 'persisted');
  assert.equal(reopened.graph.nodes[0].params.model, 'llama3.2:3b');

  fs.rmSync(dir, { recursive: true, force: true });
});

test('a corrupt or missing file falls back to the in-memory graph', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-graph-'));
  const file = path.join(dir, 'swarm.json');
  fs.writeFileSync(file, '{ broken', 'utf8');
  const snap = session(file).reload();
  assert.equal(snap.graph.nodes.length, 0, 'no crash, empty graph');

  const missing = createGraphSession({ filePath: path.join(dir, 'absent.json') }).reload();
  assert.equal(missing.graph.nodes.length, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});
