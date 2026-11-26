/**
 * File: deprecated/desktop-electron/src/lib/model-registry.js
 * Purpose: Discover model files already on disk, classify their format, and
 *          produce the inventory the Models page renders.
 * Scope: F-30 (Desktop Command Center) - docs/features/desktop-app.md
 *
 * Security:
 *  - Read-only: the registry never writes, moves or deletes a model file.
 *  - Symlinks are not followed, so a scan cannot be redirected outside the
 *    configured roots.
 *  - Directory walks are depth- and count-bounded to avoid unbounded I/O.
 */

'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

/** Extension → canonical NEXUS format id. */
const FORMAT_BY_EXT = {
  '.gguf': 'gguf',
  '.safetensors': 'safetensors',
  '.nexus': 'nexus-ternary',
  '.nxm': 'nxm-v2',
  '.nxt': 'nexus-ternary',
  '.onnx': 'onnx',
  '.pt': 'pytorch',
  '.pth': 'pytorch',
  '.bin': 'raw',
  '.npz': 'numpy',
};

/** Formats the NEXUS converter can consume, and what it produces.
 *  Label honesty (UNX-DOC-12 / UNX-GAP-21): the converter is Absmean
 *  round-to-nearest post-training quantisation; there is no calibration data,
 *  no distillation and no training behind these notes, and the SVD pass is a
 *  report-only analysis in research/weight-compiler. */
const CONVERTIBLE = {
  gguf: { produces: ['nexus-ternary', 'nexus-gguf'], note: 'GGUF tensors → 1.58-bit ternary (Absmean round-to-nearest; SVD analysis is report-only)' },
  safetensors: { produces: ['nexus-ternary'], note: 'Dense transformer → 1.58-bit ternary (Absmean post-training quantisation, no training)' },
  pytorch: { produces: ['nexus-ternary'], note: 'Requires a safetensors export first' },
  onnx: { produces: ['nexus-ternary'], note: 'Graph-level import (experimental)' },
  raw: { produces: ['nexus-ternary'], note: 'Needs a tensor manifest' },
  numpy: { produces: ['nexus-ternary'], note: 'Track 2 compiler input' },
  'nexus-ternary': { produces: [], note: 'Already in NEXUS format' },
  'nxm-v2': { produces: [], note: 'Fourth Mode Elastic Sliced .nxm v2 container' },
};

const DEFAULT_ROOTS = [
  path.join(os.homedir(), '.ollama', 'models'),
  path.join(os.homedir(), 'models'),
  path.join(os.homedir(), '.cache', 'huggingface', 'hub'),
  path.join(os.homedir(), '.lmstudio', 'models'),
  path.join(os.homedir(), '.cache', 'nexus', 'models'),
];

const MAX_DEPTH = 6;
const MAX_ENTRIES = 5000;

function formatOf(filename) {
  const ext = path.extname(filename).toLowerCase();
  return FORMAT_BY_EXT[ext] || null;
}

/**
 * Best-effort architecture hint from the file name. Purely informational: the
 * authoritative answer comes from the IR inspector once a file is opened.
 */
function archHint(name) {
  const n = String(name).toLowerCase();
  if (n.includes('mamba') || n.includes('ssm') || n.includes('state-space')) return 'mamba';
  if (n.includes('moe') || n.includes('mixtral') || /(?:^|[-_])a\d+(?:b)?(?:[-_.]|$)/.test(n)) return 'moe';
  if (n.includes('qwen')) return 'qwen';
  if (n.includes('llama')) return 'llama';
  if (n.includes('phi')) return 'phi';
  if (n.includes('gemma')) return 'gemma';
  if (n.includes('mistral')) return 'mistral';
  if (n.includes('deepseek')) return 'deepseek';
  return 'unknown';
}

function canConvert(format) {
  const entry = CONVERTIBLE[format];
  return Boolean(entry && entry.produces.length > 0);
}

function describeFormat(format) {
  return CONVERTIBLE[format] || { produces: [], note: 'Unrecognised container' };
}

/**
 * Walk a root directory and return model files.
 * @returns {{models: Array<object>, errors: Array<{path: string, message: string}>}}
 */
function scanRoot(root, options = {}) {
  const maxDepth = options.maxDepth ?? MAX_DEPTH;
  const limit = options.limit ?? MAX_ENTRIES;
  const fsImpl = options.fsImpl || fs;
  const models = [];
  const errors = [];
  let visited = 0;

  const walk = (dir, depth) => {
    if (depth > maxDepth || visited >= limit) return;
    let entries;
    try {
      entries = fsImpl.readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      errors.push({ path: dir, message: error.message });
      return;
    }
    for (const entry of entries) {
      if (visited >= limit) return;
      visited += 1;
      const full = path.join(dir, entry.name);
      // Never follow symlinks: a scan must stay inside the configured roots.
      if (entry.isSymbolicLink && entry.isSymbolicLink()) continue;
      if (entry.isDirectory && entry.isDirectory()) {
        // Ollama stores blobs under models/blobs; those are model payloads too.
        walk(full, depth + 1);
        continue;
      }
      const format = formatOf(entry.name);
      if (!format) continue;
      let stat;
      try {
        stat = fsImpl.statSync(full);
      } catch (error) {
        errors.push({ path: full, message: error.message });
        continue;
      }
      models.push({
        id: path.relative(root, full).split(path.sep).join('/'),
        name: entry.name,
        path: full,
        root,
        format,
        arch: archHint(entry.name),
        bytes: stat.size,
        mtimeMs: stat.mtimeMs,
        convertible: canConvert(format),
      });
    }
  };

  walk(root, 0);
  return { models, errors };
}

/** Scan every root; de-duplicate by real path and sort newest first. */
function scanModels(options = {}) {
  const roots = options.roots && options.roots.length ? options.roots : DEFAULT_ROOTS;
  const fsImpl = options.fsImpl || fs;
  const models = [];
  const errors = [];
  const scanned = [];

  for (const root of roots) {
    let exists = false;
    try {
      exists = fsImpl.existsSync(root) && fsImpl.statSync(root).isDirectory();
    } catch {
      exists = false;
    }
    scanned.push({ root, exists });
    if (!exists) continue;
    const result = scanRoot(root, { ...options, fsImpl });
    models.push(...result.models);
    errors.push(...result.errors);
  }

  const seen = new Set();
  const unique = models.filter((model) => {
    const key = model.path;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  unique.sort((a, b) => b.mtimeMs - a.mtimeMs || a.name.localeCompare(b.name));

  return { models: unique, errors, scanned, summary: summarise(unique) };
}

/** Totals for the Models page header. */
function summarise(models) {
  const byFormat = {};
  let bytes = 0;
  let convertible = 0;
  for (const model of models) {
    byFormat[model.format] = (byFormat[model.format] || 0) + 1;
    bytes += model.bytes || 0;
    if (model.convertible) convertible += 1;
  }
  return { count: models.length, bytes, convertible, byFormat };
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** exponent;
  return `${value >= 10 || exponent === 0 ? Math.round(value) : value.toFixed(1)} ${units[exponent]}`;
}

module.exports = {
  DEFAULT_ROOTS,
  FORMAT_BY_EXT,
  CONVERTIBLE,
  archHint,
  formatOf,
  canConvert,
  describeFormat,
  scanRoot,
  scanModels,
  summarise,
  formatBytes,
};
