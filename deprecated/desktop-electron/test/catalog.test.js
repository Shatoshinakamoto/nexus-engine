/**
 * File: test/catalog.test.js
 * Purpose: Source registry, search URL construction, host allow-listing,
 *          result normalisation and pull-plan shape.
 * Scope: F-30 (Model discovery and catalog) - docs/features/desktop-app.md
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  SOURCES,
  assertHostAllowed,
  getSource,
  listSources,
  normalize,
  normalizeHuggingFace,
  normalizeOllama,
  pullPlan,
  searchRequest,
} = require('../src/lib/catalog.js');

test('every advertised source carries an honest status', () => {
  const sources = listSources();
  assert.deepEqual(sources.map((s) => s.id).sort(), ['huggingface', 'mamba', 'ollama', 'ternary']);
  for (const source of sources) {
    assert.ok(['live', 'experimental', 'planned', 'link-only'].includes(source.status), source.id);
    assert.ok(source.note.length > 10, `${source.id} needs an explanatory note`);
  }
  assert.equal(getSource('ternary').status, 'planned');
});

test('hugging face search builds an encoded API request', () => {
  const request = searchRequest('huggingface', 'qwen 2.5', { limit: 500 });
  assert.equal(request.available, true);
  const url = new URL(request.url);
  assert.equal(url.origin + url.pathname, 'https://huggingface.co/api/models');
  assert.equal(url.searchParams.get('search'), 'qwen 2.5');
  assert.equal(url.searchParams.get('limit'), '50', 'limit is clamped to 50');
  assert.equal(url.searchParams.get('full'), 'false');
});

test('mamba search reuses hugging face with a filter', () => {
  const request = searchRequest('mamba', 'mamba-2');
  assert.equal(new URL(request.url).searchParams.get('filter'), 'mamba');
});

test('ollama and the ternary registry do not pretend to have a JSON API', () => {
  const ollama = searchRequest('ollama', 'llama3');
  assert.equal(ollama.available, false);
  assert.match(ollama.reason, /no public JSON search API/);
  assert.match(ollama.browseUrl, /^https:\/\/ollama\.com\/library/);

  const ternary = searchRequest('ternary', 'anything');
  assert.equal(ternary.available, false);
  assert.match(ternary.reason, /no queryable endpoint/);
});

test('egress is restricted to allow-listed hosts', () => {
  assert.equal(assertHostAllowed('huggingface', 'https://huggingface.co/api/models'), true);
  assert.throws(() => assertHostAllowed('huggingface', 'https://evil.example/api'), /not allow-listed/);
  assert.throws(() => assertHostAllowed('huggingface', 'not a url'), /Malformed/);
  assert.throws(() => getSource('nope'), /Unknown model source/);
});

test('hugging face results normalise into catalogue rows', () => {
  const rows = normalizeHuggingFace([
    {
      id: 'Qwen/Qwen2.5-7B-Instruct-GGUF',
      downloads: 12345,
      likes: 99,
      lastModified: '2026-01-02T03:04:05.000Z',
      tags: ['gguf', 'text-generation'],
    },
    { id: 'microsoft/BitNet-b1.58-2B-4T', tags: ['safetensors'] },
    { nope: true },
  ]);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].name, 'Qwen2.5-7B-Instruct-GGUF');
  assert.deepEqual(rows[0].formats, ['gguf']);
  assert.equal(rows[0].url, 'https://huggingface.co/Qwen/Qwen2.5-7B-Instruct-GGUF');
  assert.equal(rows[1].downloads, 0);
});

test('ollama tags normalise with tag, family and size', () => {
  const rows = normalizeOllama({
    models: [
      {
        name: 'llama3.2:3b',
        size: 2019393189,
        modified_at: '2026-02-01T00:00:00Z',
        details: { family: 'llama', parameter_size: '3.2B', quantization_level: 'Q4_K_M' },
      },
      { name: 'phi3' },
      { bogus: 1 },
    ],
  });
  assert.equal(rows.length, 2);
  assert.deepEqual(
    { name: rows[0].name, tag: rows[0].tag, family: rows[0].family, quant: rows[0].quantization },
    { name: 'llama3.2', tag: '3b', family: 'llama', quant: 'Q4_K_M' },
  );
  assert.equal(rows[1].tag, 'latest');
  assert.equal(normalize('ternary', []).length, 0);
});

test('pull plans describe pull → inspect → convert → register → serve', () => {
  const plan = pullPlan('huggingface', 'Qwen/Qwen2.5-7B-Instruct-GGUF', { targetFormat: 'nexus-ternary' });
  assert.equal(plan.executable, true);
  assert.deepEqual(plan.steps.map((s) => s.step), ['pull', 'inspect', 'convert', 'register', 'serve']);
  assert.match(plan.steps[0].transport, /https/);

  const ollama = pullPlan('ollama', 'llama3.2:3b');
  assert.match(ollama.steps[0].transport, /127\.0\.0\.1:11434\/api\/pull/);

  const blocked = pullPlan('ternary', 'local-model');
  assert.equal(blocked.executable, false);
  assert.equal(blocked.steps[0].step, 'blocked');

  assert.throws(() => pullPlan('huggingface', '  '), /reference is required/);
  assert.throws(() => pullPlan('huggingface', 'x', { targetFormat: 'zip' }), /Unknown target format/);
  assert.equal(pullPlan('huggingface', 'Qwen/Qwen2.5-7B-Instruct-GGUF', { targetFormat: 'nexus-gguf' }).targetFormat, 'nexus-gguf');
  assert.equal(pullPlan('huggingface', 'Qwen/Qwen2.5-7B-Instruct-GGUF', { targetFormat: 'nxm-v2' }).targetFormat, 'nxm-v2');
  assert.deepEqual(Object.keys(SOURCES).sort(), ['huggingface', 'mamba', 'ollama', 'ternary']);
});
