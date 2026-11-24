/**
 * File: test/proxy-client.test.js
 * Purpose: Contract tests for the nexus-proxy HTTP client (loopback guard, endpoints, errors, timeouts).
 * Scope: F-29 (Desktop Command Center) - see docs/features/desktop-app.md
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { createProxyClient, ProxyError } = require('../src/lib/proxy-client.js');

function jsonResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => JSON.stringify(body),
  };
}

test('defaults to the loopback proxy and normalises the base URL', () => {
  const client = createProxyClient({ fetchImpl: async () => jsonResponse({ status: 'ok' }) });
  assert.equal(client.baseUrl, 'http://127.0.0.1:11435');

  const trailing = createProxyClient({
    baseUrl: 'http://127.0.0.1:11435/',
    fetchImpl: async () => jsonResponse({}),
  });
  assert.equal(trailing.baseUrl, 'http://127.0.0.1:11435');
});

test('refuses a non-loopback host unless explicitly allowed', () => {
  assert.throws(
    () => createProxyClient({ baseUrl: 'http://example.com:11435' }),
    (error) => error instanceof ProxyError && /non-loopback/.test(error.message),
  );

  const allowed = createProxyClient({
    baseUrl: 'http://example.com:11435',
    allowRemote: true,
    fetchImpl: async () => jsonResponse({ status: 'ok' }),
  });
  assert.equal(allowed.baseUrl, 'http://example.com:11435');
});

test('health() hits GET /health and returns the parsed body', async () => {
  const calls = [];
  const client = createProxyClient({
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return jsonResponse({ status: 'ok', service: 'nexus-proxy' });
    },
  });

  const body = await client.health();
  assert.deepEqual(body, { status: 'ok', service: 'nexus-proxy' });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'http://127.0.0.1:11435/health');
  assert.equal(calls[0].init.method, 'GET');
});

test('POST helpers send JSON bodies with the right paths', async () => {
  const calls = [];
  const client = createProxyClient({
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return jsonResponse({ status: 'ok' });
    },
  });

  await client.chat({ model: 'mock', messages: [] });
  await client.executeTool({ tool: 'capability.find', args: {} });
  await client.airlockIngest({ tool_name: 'fs.read', payload: 'x' });
  await client.executeWorkflow({ steps: [] });
  await client.openaiChat({ model: 'mock', messages: [] });

  assert.deepEqual(
    calls.map((call) => call.url.replace('http://127.0.0.1:11435', '')),
    ['/api/chat', '/nexus/tools/execute', '/nexus/airlock/ingest', '/nexus/workflows/execute', '/v1/chat/completions'],
  );
  for (const call of calls) {
    assert.equal(call.init.method, 'POST');
    assert.equal(call.init.headers['content-type'], 'application/json');
    assert.equal(typeof call.init.body, 'string');
  }
});

test('non-2xx responses become ProxyError with status and message', async () => {
  const client = createProxyClient({
    fetchImpl: async () => jsonResponse({ error: 'Route not found', status: 404 }, 404),
  });

  await assert.rejects(client.stateSummary(), (error) => {
    assert.ok(error instanceof ProxyError);
    assert.equal(error.status, 404);
    assert.equal(error.message, 'Route not found');
    return true;
  });
});

test('non-JSON bodies are preserved instead of throwing', async () => {
  const client = createProxyClient({
    fetchImpl: async () => ({ ok: true, status: 200, text: async () => 'plain text' }),
  });
  assert.deepEqual(await client.tags(), { raw: 'plain text' });
});

test('a hung upstream aborts at the configured timeout', async () => {
  const client = createProxyClient({
    timeoutMs: 20,
    fetchImpl: (url, init) =>
      new Promise((resolve, reject) => {
        init.signal.addEventListener('abort', () => {
          const error = new Error('aborted');
          error.name = 'AbortError';
          reject(error);
        });
      }),
  });

  await assert.rejects(client.health(), (error) => {
    assert.ok(error instanceof ProxyError);
    assert.match(error.message, /Timed out after 20ms calling \/health/);
    return true;
  });
});

test('connection failures are reported with the base URL', async () => {
  const client = createProxyClient({
    fetchImpl: async () => {
      throw new Error('ECONNREFUSED');
    },
  });
  await assert.rejects(client.health(), /Cannot reach nexus-proxy at http:\/\/127\.0\.0\.1:11435/);
});

test('preserves x-nexus-* headers and supports inspect/route/prune actions', async () => {
  const seen = [];
  const client = createProxyClient({
    fetchImpl: async (url, init) => {
      seen.push({ url, method: init.method });
      return {
        ok: true,
        status: 200,
        headers: new Map([
          ['x-nexus-prefix-hash', 'abc123456789'],
          ['x-nexus-tokens-saved', '99'],
          ['content-type', 'application/json'],
        ]),
        text: async () => JSON.stringify({ ok: true }),
      };
    },
  });

  await client.stateDetails();
  await client.toolsList();
  await client.toolsRoute({ q: 'read file', top_k: 3 });
  await client.artifactsList();
  await client.graphGet({ session_id: 's-1' });
  await client.statePrune({});

  assert.deepEqual(client.getLastHeaders(), {
    'x-nexus-prefix-hash': 'abc123456789',
    'x-nexus-tokens-saved': '99',
  });
  assert.ok(seen.some((c) => c.url.endsWith('/nexus/tools/route?q=read%20file&top_k=3')));
  assert.ok(seen.some((c) => c.url.endsWith('/nexus/graph?session_id=s-1')));
  assert.ok(seen.some((c) => c.url.endsWith('/nexus/state/prune') && c.method === 'POST'));
});

test('invokeWithHeaders isolates per-request x-nexus-* headers across concurrent calls and hits new proxy endpoints', async () => {
  const client = createProxyClient({
    fetchImpl: async (url) => {
      const tag = url.includes('/nexus/memories') ? 'mem_hdr' : 'fail_hdr';
      return {
        ok: true,
        status: 200,
        headers: new Map([['x-nexus-prefix-hash', tag]]),
        text: async () => JSON.stringify({ url }),
      };
    },
  });

  const [memRes, failRes] = await Promise.all([
    client.invokeWithHeaders('memoriesList', { session_id: 's1', limit: 10 }),
    client.invokeWithHeaders('failuresList', { session_id: 's1' }),
  ]);
  assert.equal(memRes.headers['x-nexus-prefix-hash'], 'mem_hdr');
  assert.equal(failRes.headers['x-nexus-prefix-hash'], 'fail_hdr');
  await client.memoriesUpsert({ content: 'ok' });
  await client.memoriesDelete({ id: 'mem_1' });
  await client.failuresClear({});
  await client.generate({ model: 'm', prompt: 'hi' });
  await client.ps();
  await client.openaiModels();
});

