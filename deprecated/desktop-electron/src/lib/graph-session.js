/**
 * File: deprecated/desktop-electron/src/lib/graph-session.js
 * Purpose: Authoritative, single-document editor state for the swarm graph.
 *          The renderer never mutates a graph directly; it sends operations and
 *          receives a new immutable snapshot plus validation.
 * Scope: F-31 (Desktop Command Center) - docs/features/desktop-app.md
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');

const graph = require('./graph.js');

const OPS = new Set(['add', 'update', 'remove', 'connect', 'disconnect', 'unlinkNode', 'rename', 'load', 'reset']);

function reduce(current, op) {
  if (!op || typeof op !== 'object' || !OPS.has(op.kind)) {
    throw new Error(`Unknown graph operation: ${op && op.kind}`);
  }
  switch (op.kind) {
    case 'add':
      return graph.addNode(current, op.type, op.params || {}, op.position);
    case 'update':
      return graph.updateNode(current, op.id, op.patch || {});
    case 'remove':
      return graph.removeNode(current, op.id);
    case 'connect':
      return graph.connect(current, op.from, op.to);
    case 'disconnect':
      return graph.disconnect(current, op.id);
    case 'unlinkNode':
      return graph.unlinkNode(current, op.id);
    case 'rename': {
      const name = String(op.name || '').trim();
      if (!name) throw new Error('A graph needs a name');
      const next = graph.clone(current);
      next.name = name;
      return next;
    }
    case 'load':
      return graph.deserialize(op.text);
    case 'reset':
      return graph.createGraph(String(op.name || 'untitled-swarm'));
    default:
      throw new Error(`Unhandled graph operation: ${op.kind}`);
  }
}

/**
 * @param {{filePath?: string|null, fsImpl?: object, initial?: object}} options
 */
function createGraphSession(options = {}) {
  const fsImpl = options.fsImpl || fs;
  const filePath = options.filePath || null;
  let current = options.initial || graph.createGraph();

  function persist() {
    if (!filePath) return;
    try {
      fsImpl.mkdirSync(path.dirname(filePath), { recursive: true });
      fsImpl.writeFileSync(filePath, graph.serialize(current), 'utf8');
    } catch {
      // A read-only profile must not break editing; the in-memory graph stands.
    }
  }

  function snapshot() {
    return {
      graph: graph.clone(current),
      validation: graph.validate(current),
      nodeTypes: graph.NODE_TYPES,
      error: null,
    };
  }

  return {
    get filePath() {
      return filePath;
    },
    snapshot,
    apply(op) {
      try {
        current = reduce(current, op);
        persist();
        return { ...snapshot(), ok: true };
      } catch (error) {
        return { ...snapshot(), ok: false, error: error.message };
      }
    },
    reload() {
      if (!filePath) return snapshot();
      try {
        current = graph.deserialize(fsImpl.readFileSync(filePath, 'utf8'));
      } catch {
        // Missing or corrupt file: keep the in-memory graph.
      }
      return snapshot();
    },
  };
}

module.exports = { OPS, reduce, createGraphSession };
