/**
 * File: test/model-registry.test.js
 * Purpose: Format classification, bounded scanning, and inventory summary.
 * Scope: F-30 (Model discovery and catalog) - docs/features/desktop-app.md
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const {
  archHint,
  canConvert,
  describeFormat,
  formatBytes,
  formatOf,
  scanModels,
} = require('../src/lib/model-registry.js');

/** Minimal in-memory fs implementing the calls the registry makes. */
function fakeFs(tree) {
  // Normalize separators so the in-memory tree behaves identically on POSIX
  // and Windows, where path.join() emits different separators.
  const key = (p) => path.posix.normalize(String(p).replaceAll('\\', '/'));
  const isDir = (p) => tree[key(p)] && tree[key(p)].type === 'dir';
  return {
    existsSync: (p) => Object.hasOwn(tree, key(p)),
    statSync: (p) => {
      const entry = tree[key(p)];
      if (!entry) throw new Error(`ENOENT ${p}`);
      return { size: entry.size || 0, mtimeMs: entry.mtimeMs || 0, isDirectory: () => entry.type === 'dir' };
    },
    readdirSync: (p) => {
      const entry = tree[key(p)];
      if (!entry || entry.type !== 'dir') throw new Error(`ENOTDIR ${p}`);
      return entry.children.map((name) => {
        const child = tree[key(path.join(p, name))];
        if (!child) throw new Error(`ENOENT ${path.join(p, name)}`);
        return {
          name,
          isDirectory: () => child.type === 'dir',
          isSymbolicLink: () => Boolean(child.symlink),
        };
      });
    },
    isDir,
  };
}

test('classifies known containers and ignores everything else', () => {
  assert.equal(formatOf('llama-3.2-3b.gguf'), 'gguf');
  assert.equal(formatOf('model.safetensors'), 'safetensors');
  assert.equal(formatOf('qwen.nexus'), 'nexus-ternary');
  assert.equal(formatOf('WEIGHTS.BIN'), 'raw');
  assert.equal(formatOf('README.md'), null);
  assert.equal(formatOf('no-extension'), null);
});

test('reports which formats the converter can consume', () => {
  assert.equal(canConvert('gguf'), true);
  assert.equal(canConvert('safetensors'), true);
  assert.equal(canConvert('nexus-ternary'), false, 'already converted');
  assert.equal(canConvert('unknown'), false);
  assert.deepEqual(describeFormat('gguf').produces, ['nexus-ternary', 'nexus-gguf']);
  assert.match(describeFormat('mystery').note, /Unrecognised/);
});

test('architecture hints stay advisory', () => {
  assert.equal(archHint('mamba-2.8b.safetensors'), 'mamba');
  assert.equal(archHint('mixtral-8x7b.gguf'), 'moe');
  assert.equal(archHint('qwen2.5-7b-instruct.gguf'), 'qwen');
  assert.equal(archHint('weights.gguf'), 'unknown');
});

test('scans a tree, skips symlinks, and records sizes', () => {
  const root = '/models';
  const tree = {
    '/models': { type: 'dir', children: ['a.gguf', 'sub', 'link.gguf'] },
    '/models/a.gguf': { size: 1024, mtimeMs: 5 },
    '/models/link.gguf': { size: 1, symlink: true },
    '/models/sub': { type: 'dir', children: ['b.safetensors', 'notes.txt'] },
    '/models/sub/b.safetensors': { size: 2048, mtimeMs: 9 },
    '/models/sub/notes.txt': { size: 3 },
  };

  const result = scanModels({ roots: [root], fsImpl: fakeFs(tree) });
  assert.deepEqual(result.models.map((m) => m.name).sort(), ['a.gguf', 'b.safetensors']);
  assert.equal(result.models.find((m) => m.name === 'a.gguf').id, 'a.gguf');
  assert.equal(result.models.find((m) => m.name === 'b.safetensors').id, 'sub/b.safetensors');
  assert.equal(result.models.find((m) => m.name === 'a.gguf').convertible, true);
  assert.equal(path.relative(path.resolve(root), result.models[0].path).startsWith('..'), false);
});

test('missing roots are reported, not thrown', () => {
  const tree = { '/models': { type: 'dir', children: [] } };
  const result = scanModels({ roots: ['/nope', '/models'], fsImpl: fakeFs(tree) });
  assert.deepEqual(result.scanned, [
    { root: '/nope', exists: false },
    { root: '/models', exists: true },
  ]);
  assert.equal(result.models.length, 0);
});

test('summary totals bytes and per-format counts', () => {
  const tree = {
    '/m': { type: 'dir', children: ['a.gguf', 'b.gguf', 'c.nexus'] },
    '/m/a.gguf': { size: 100, mtimeMs: 3 },
    '/m/b.gguf': { size: 200, mtimeMs: 2 },
    '/m/c.nexus': { size: 50, mtimeMs: 1 },
  };
  const { summary } = scanModels({ roots: ['/m'], fsImpl: fakeFs(tree) });
  assert.equal(summary.count, 3);
  assert.equal(summary.bytes, 350);
  assert.equal(summary.convertible, 2);
  assert.deepEqual(summary.byFormat, { gguf: 2, 'nexus-ternary': 1 });
});

test('formatBytes is human readable', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(999), '999 B');
  assert.equal(formatBytes(1024), '1.0 KB');
  assert.equal(formatBytes(1024 ** 3 * 6), '6.0 GB');
});

test('archHint avoids -awq and -alpha false positives while matching -a3b, -a2.7b, and mixtral MoE tags', () => {
  const { archHint } = require('../src/lib/model-registry.js');
  assert.equal(archHint('Qwen2.5-7B-Instruct-AWQ.safetensors'), 'qwen');
  assert.equal(archHint('llama-3.2-3b-alpha.gguf'), 'llama');
  assert.equal(archHint('Qwen1.5-A2.7B-Chat.gguf'), 'moe');
  assert.equal(archHint('Qwen3-30B-A3B.gguf'), 'moe');
  assert.equal(archHint('mixtral-8x7b.gguf'), 'moe');
});
