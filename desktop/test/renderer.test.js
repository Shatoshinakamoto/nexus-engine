/**
 * File: test/renderer.test.js
 * Purpose: Runs the renderer controller against a minimal fake DOM to prove the
 *          UI wiring resolves, the request payloads match the proxy contract,
 *          and every element the controller touches exists in index.html.
 * Scope: F-21 (Desktop Command Center) - see docs/features/desktop-app.md
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const RENDERER = path.join(__dirname, '..', 'src', 'renderer');
const html = fs.readFileSync(path.join(RENDERER, 'index.html'), 'utf8');
const source = fs.readFileSync(path.join(RENDERER, 'app.js'), 'utf8');

function htmlIds() {
  return new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
}

function element(id) {
  return {
    id,
    value: '',
    textContent: '—',
    scrollTop: 0,
    scrollHeight: 0,
    disabled: false,
    dataset: {},
    classes: new Set(),
    handlers: {},
    classList: {
      add: (name) => classesAdd(id, name),
      remove: (name) => classesRemove(id, name),
      toggle: (name, on) => (on ? classesAdd(id, name) : classesRemove(id, name)),
    },
    addEventListener(event, fn) {
      this.handlers[event] = fn;
    },
  };
}

const registry = new Map();
function classesAdd(id, name) {
  registry.get(id).classes.add(name);
}
function classesRemove(id, name) {
  registry.get(id).classes.delete(name);
}

function buildDom() {
  const ids = htmlIds();
  for (const id of ids) registry.set(id, element(id));
  const document = { getElementById: (id) => registry.get(id) || null };
  return { document, ids };
}

function loadRenderer(nexusStub) {
  const { document, ids } = buildDom();
  const window = { nexus: nexusStub };
  vm.runInNewContext(source, { window, document, JSON, String, console }, { filename: 'app.js' });
  return { window, document, ids };
}

// Objects created inside the vm context carry a different prototype, so deep
// comparisons go through JSON.
function plain(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function recorder() {
  const calls = [];
  const listeners = new Map();
  const stub = {
    call: async (action, body) => {
      calls.push({ action, body });
      return { ok: true, data: { action } };
    },
    start: async () => {
      calls.push({ action: 'start' });
      return { state: 'running' };
    },
    stop: async () => {
      calls.push({ action: 'stop' });
      return { state: 'stopped' };
    },
    status: async () => ({ state: 'stopped' }),
    logs: async () => [{ stream: 'stdout', line: 'ready' }],
    on: (event, fn) => {
      listeners.set(event, fn);
      return () => listeners.delete(event);
    },
  };
  return { stub, calls, listeners };
}

test('every element the controller looks up exists in index.html', () => {
  const ids = htmlIds();
  const lookups = new Set([...source.matchAll(/\$\('([^']+)'\)/g)].map((m) => m[1]));
  assert.ok(lookups.size >= 15, `expected a populated UI, saw ${lookups.size} lookups`);
  for (const id of lookups) {
    assert.ok(ids.has(id), `app.js references #${id} but index.html has no such element`);
  }
});

test('index.html ships a strict CSP and no inline script', () => {
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /default-src 'none'/);
  assert.match(html, /connect-src 'none'/);
  assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, 'no inline <script> blocks');
  assert.match(html, /<script src="app\.js"><\/script>/);
});

test('probe buttons call the matching proxy actions', async () => {
  const { stub, calls } = recorder();
  const { document } = loadRenderer(stub);

  await document.getElementById('healthBtn').handlers.click();
  await document.getElementById('stateBtn').handlers.click();

  assert.deepEqual(calls.map((c) => c.action), ['health', 'stateSummary']);
  assert.equal(calls[0].body, undefined);
});

test('chat sends model + messages, and renders the response', async () => {
  const { stub, calls } = recorder();
  const { document } = loadRenderer(stub);

  document.getElementById('chatInput').value = '  summarise the repo  ';
  document.getElementById('chatModel').value = 'qwen2.5';
  await document.getElementById('chatBtn').handlers.click();

  assert.equal(calls.length, 1);
  assert.equal(calls[0].action, 'chat');
  assert.deepEqual(plain(calls[0].body), {
    model: 'qwen2.5',
    messages: [{ role: 'user', content: 'summarise the repo' }],
    stream: false,
  });
  assert.match(document.getElementById('chatOut').textContent, /chat/);

  // empty prompt short-circuits without an RPC
  document.getElementById('chatInput').value = '   ';
  await document.getElementById('chatBtn').handlers.click();
  assert.equal(calls.length, 1);
});

test('tool execution uses the proxy `args` field and survives bad JSON', async () => {
  const { stub, calls } = recorder();
  const { document } = loadRenderer(stub);

  document.getElementById('toolName').value = 'filesystem:read_file';
  document.getElementById('toolArgs').value = '{"path":"README.md"}';
  await document.getElementById('toolBtn').handlers.click();

  assert.equal(calls[0].action, 'executeTool');
  assert.deepEqual(plain(calls[0].body), {
    tool_name: 'filesystem:read_file',
    args: { path: 'README.md' },
  });
  assert.equal('arguments' in calls[0].body, false, 'proxy expects `args`, not `arguments`');

  document.getElementById('toolArgs').value = '{not json';
  await document.getElementById('toolBtn').handlers.click();
  assert.equal(calls.length, 1, 'invalid JSON must not reach the proxy');
  assert.match(document.getElementById('toolOut').textContent, /Invalid JSON/);
  assert.ok(document.getElementById('toolOut').classes.has('error'));
});

test('airlock ingest posts tool_name + raw payload', async () => {
  const { stub, calls } = recorder();
  const { document } = loadRenderer(stub);

  document.getElementById('ingestTool').value = 'fs.read';
  document.getElementById('ingestPayload').value = '{"lines":["a"]}';
  await document.getElementById('ingestBtn').handlers.click();

  assert.equal(calls[0].action, 'airlockIngest');
  assert.deepEqual(plain(calls[0].body), { tool_name: 'fs.read', payload: '{"lines":["a"]}' });
});

test('supervisor events drive the status pill and the log pane', async () => {
  const { stub, listeners, calls } = recorder();
  const { document } = loadRenderer(stub);
  await new Promise((resolve) => setImmediate(resolve));

  listeners.get('supervisor:state')('running');
  const dot = document.getElementById('stateDot');
  const label = document.getElementById('stateLabel');
  assert.equal(dot.dataset.state, 'running');
  assert.equal(label.textContent, 'running');
  assert.equal(document.getElementById('startBtn').disabled, true);
  assert.equal(document.getElementById('stopBtn').disabled, false);

  document.getElementById('logsOut').textContent = '—';
  listeners.get('supervisor:log')({ stream: 'stdout', line: 'listening on 11435' });
  assert.equal(document.getElementById('logsOut').textContent, '[stdout] listening on 11435');

  await document.getElementById('logsBtn').handlers.click();
  assert.equal(calls.some((c) => c.action === 'logs'), false, 'logs come from the dedicated channel');

  listeners.get('supervisor:state')('stopped');
  assert.equal(document.getElementById('startBtn').disabled, false);
});
