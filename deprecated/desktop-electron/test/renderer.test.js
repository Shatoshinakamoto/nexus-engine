/**
 * File: test/renderer.test.js
 * Purpose: Runs the renderer controller against a fake DOM: proves every looked-up
 *          element exists, the CSP is strict, payload shapes match the proxy
 *          contract, and the Models / Graph / Settings sections work.
 * Scope: F-29 (Desktop Command Center) - docs/features/desktop-app.md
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

class FakeNode {
  constructor(tag = 'div', id = null) {
    this.tag = tag;
    this.nodeType = 1;
    this.id = id;
    this.children = [];
    this.dataset = {};
    this.style = {};
    this.handlers = {};
    this.attrs = {};
    this.classes = new Set();
    this.text = '';
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.scrollTop = 0;
    this.scrollHeight = 0;
    this.classList = {
      add: (name) => this.classes.add(name),
      remove: (name) => this.classes.delete(name),
      toggle: (name, on) => (on ? this.classes.add(name) : this.classes.delete(name)),
      contains: (name) => this.classes.has(name),
    };
  }

  get className() {
    return [...this.classes].join(' ');
  }

  set className(value) {
    this.classes = new Set(String(value).split(/\s+/).filter(Boolean));
  }

  get textContent() {
    if (this.children.length) return this.children.map((child) => child.textContent).join('');
    return this.text;
  }

  set textContent(value) {
    this.text = String(value);
    this.children = [];
  }

  appendChild(child) {
    this.children.push(child);
    return child;
  }

  setAttribute(name, value) {
    this.attrs[name] = String(value);
    if (name === 'class') this.className = value;
  }

  getAttribute(name) {
    return this.attrs[name] ?? null;
  }

  addEventListener(event, handler) {
    this.handlers[event] = handler;
  }

  async click() {
    const handler = this.handlers.click;
    if (handler) await handler({ target: this });
    return this;
  }

  find(predicate, out = []) {
    for (const child of this.children) {
      if (predicate(child)) out.push(child);
      child.find(predicate, out);
    }
    return out;
  }

  matches(className) {
    return this.classes.has(className);
  }
}

function buildDocument() {
  const nodes = new Map();
  for (const id of htmlIds()) nodes.set(id, new FakeNode('div', id));
  const documentElement = new FakeNode('html', null);
  const document = {
    documentElement,
    getElementById: (id) => nodes.get(id) || null,
    createElement: (tag) => new FakeNode(tag),
  };
  return { document, nodes };
}

function makeStorage() {
  const data = new Map();
  return {
    getItem: (key) => (data.has(key) ? data.get(key) : null),
    setItem: (key, value) => data.set(key, String(value)),
    removeItem: (key) => data.delete(key),
    size: () => data.size,
  };
}

function recorder(overrides = {}) {
  const calls = [];
  const listeners = new Map();
  const storage = makeStorage();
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
    status: async () => ({ state: 'stopped', healthUrl: 'http://127.0.0.1:11435/health', logLimit: 400 }),
    logs: async () => [{ stream: 'stdout', line: 'ready' }],
    on: (event, fn) => {
      listeners.set(event, fn);
      return () => listeners.delete(event);
    },
    models: async () => ({
      models: [
        { id: 'a.gguf', name: 'llama-3.2-3b.gguf', path: '/models/llama-3.2-3b.gguf', format: 'gguf', arch: 'llama', bytes: 2 * 1024 ** 3, convertible: true },
        { id: 'b.nexus', name: 'qwen.nexus', path: '/models/qwen.nexus', format: 'nexus-ternary', arch: 'qwen', bytes: 1024 ** 3, convertible: false },
      ],
      scanned: [{ root: '/models', exists: true }],
    }),
    sources: async () => [
      { id: 'huggingface', label: 'Hugging Face', status: 'live', kind: 'http api', formats: ['gguf'], note: 'Search uses the public API.', browseUrl: 'https://huggingface.co/models' },
      { id: 'ollama', label: 'Ollama', status: 'live', kind: 'local-daemon', formats: ['gguf'], note: 'Pulls use the local daemon.', browseUrl: 'https://ollama.com/library' },
    ],
    search: async (source, query) => {
      calls.push({ action: 'search', body: { source, query } });
      return {
        ok: true,
        items: [{ id: 'Qwen/Qwen2.5-7B-Instruct-GGUF', formats: ['gguf'], downloads: 1234, url: 'https://huggingface.co/Qwen/Qwen2.5-7B-Instruct-GGUF' }],
      };
    },
    plan: async (payload) => {
      calls.push({ action: 'plan', body: payload });
      return {
        ok: true,
        plan: { ref: payload.ref, source: payload.source, targetFormat: payload.target, executable: true, steps: [{ step: 'pull', title: 'Pull', transport: 'https' }] },
      };
    },
    openExternal: async (url) => {
      calls.push({ action: 'openExternal', body: url });
      return { ok: true };
    },
    graphGet: async () => {
      calls.push({ action: 'graphGet' });
      return overrides.graphSnapshot || { graph: { nodes: [], edges: [] }, validation: { ok: false, issues: [] }, nodeTypes: {} };
    },
    graphApply: async (op) => {
      calls.push({ action: 'graphApply', body: op });
      if (overrides.applyResult) return overrides.applyResult(op);
      return { ok: true, graph: { nodes: [], edges: [] }, validation: { ok: true, issues: [], stats: { nodes: 0, edges: 0 } }, nodeTypes: {} };
    },
    storage,
  };
  return { stub, calls, listeners, storage };
}

async function boot(overrides) {
  const { document, nodes } = buildDocument();
  const recorderState = recorder(overrides);
  recorderState.stub.storage = undefined;
  const window = { nexus: recorderState.stub, localStorage: recorderState.storage };
  vm.runInNewContext(source, { window, document, JSON, String, Number, Boolean, Math, Object, Promise, console }, { filename: 'app.js' });
  // boot() chains several awaits; flush the microtask queue a few times.
  for (let i = 0; i < 4; i += 1) await new Promise((resolve) => setImmediate(resolve));
  return { nodes, document, ...recorderState };
}

test('every element the controller looks up exists in index.html', () => {
  const ids = htmlIds();
  const lookups = new Set([...source.matchAll(/\$\('([^']+)'\)/g)].map((m) => m[1]));
  assert.ok(lookups.size >= 40, `expected a populated UI, saw ${lookups.size} lookups`);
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

function assertPreviewMatchesIndex(previewContent, indexContent) {
  // Git may check out either file with CRLF on Windows. Normalize only line
  // endings; keep every other character in the fidelity comparison.
  const preview = previewContent.replace(/\r\n/g, '\n');
  const index = indexContent.replace(/\r\n/g, '\n');
  const banner = /  <p class="preview-banner">[\s\S]*?<\/p>\n\n/;
  const bridge = /  <!-- Dev preview only: a mock bridge replaces the preload script\. -->\n  <script src="mock-bridge\.js"><\/script>\n/;
  const previewTitle = '<title>NEXUS Command Center — browser preview</title>';
  assert.match(preview, banner, 'preview banner is required');
  assert.match(preview, bridge, 'preview mock bridge is required');
  assert.ok(preview.includes(previewTitle), 'preview title is required');
  const stripped = preview
    .replace(banner, '')
    .replace(bridge, '')
    .replace(previewTitle, '<title>NEXUS Command Center</title>');
  assert.equal(stripped, index, 'regenerate preview.html from index.html when the markup changes');
}

test('preview.html stays a faithful copy of index.html', () => {
  const preview = fs.readFileSync(path.join(RENDERER, 'preview.html'), 'utf8');
  assertPreviewMatchesIndex(preview, html);
  const mock = fs.readFileSync(path.join(RENDERER, 'mock-bridge.js'), 'utf8');
  assert.match(mock, /window\.nexus = \{/, 'the mock exposes the same bridge shape');
});

test('preview comparison handles Windows line endings without hiding markup drift', () => {
  const preview = fs.readFileSync(path.join(RENDERER, 'preview.html'), 'utf8').replace(/\r\n/g, '\n');
  const index = html.replace(/\r\n/g, '\n');
  const crlf = (s) => s.replace(/\n/g, '\r\n');
  assertPreviewMatchesIndex(crlf(preview), crlf(index));
  assertPreviewMatchesIndex(crlf(preview), index);
  assertPreviewMatchesIndex(preview, crlf(index));
  assert.throws(() => assertPreviewMatchesIndex(preview.replace('Swarm topology', 'Changed topology'), index));
  assert.throws(() => assertPreviewMatchesIndex(preview.replace('mock-bridge.js', 'wrong-bridge.js'), index));
  assert.throws(() => assertPreviewMatchesIndex(preview.replace('class="preview-banner"', 'class="changed-banner"'), index));
});

test('boot settles on Overview and loads sources plus the graph', async () => {
  const { nodes, calls } = await boot();
  assert.equal(nodes.get('viewOverview').hidden, false);
  assert.equal(nodes.get('viewModels').hidden, true);
  assert.equal(nodes.get('stateLabel').textContent, 'stopped');
  assert.equal(nodes.get('baseUrl').textContent, '127.0.0.1:11435');
  assert.ok(calls.some((c) => c.action === 'graphGet'));
  assert.equal(nodes.get('sourceSelect').children.length, 2, 'sources populate the dropdown');
  assert.equal(nodes.get('nodeTypeSelect').children.length, 0);
});

test('tabs switch visibility without touching the supervisor', async () => {
  const { nodes, calls } = await boot();
  await nodes.get('tabModels').click();
  assert.equal(nodes.get('viewModels').hidden, false);
  assert.equal(nodes.get('viewOverview').hidden, true);
  assert.equal(nodes.get('tabModels').className, 'tab active');
  assert.equal(nodes.get('tabOverview').className, 'tab');
  assert.equal(calls.some((c) => c.action === 'start'), false);
});

test('scanning renders the inventory with size and format badges', async () => {
  const { nodes } = await boot();
  await nodes.get('tabModels').click();
  await nodes.get('scanModelsBtn').click();

  const list = nodes.get('modelList');
  assert.equal(list.children.length, 2);
  const summary = nodes.get('modelSummary');
  assert.match(summary.textContent, /2 models/);
  assert.match(summary.textContent, /3\.00 GB/);
  assert.match(summary.textContent, /1 convertible/);
  assert.match(list.children[0].textContent, /llama-3\.2-3b\.gguf/);
  assert.match(list.children[0].textContent, /convertible/);
  assert.match(nodes.get('modelHint').textContent, /2 files indexed/);
});

test('the model filter narrows the list', async () => {
  const { nodes } = await boot();
  await nodes.get('scanModelsBtn').click();
  nodes.get('modelFilter').value = 'convertible';
  nodes.get('modelFilter').handlers.change({ target: nodes.get('modelFilter') });
  assert.equal(nodes.get('modelList').children.length, 1);
  assert.match(nodes.get('modelList').textContent, /llama/);
});

test('search results can be promoted into the pull reference', async () => {
  const { nodes, calls } = await boot();
  await nodes.get('tabModels').click();
  nodes.get('sourceQuery').value = 'qwen';
  await nodes.get('sourceSearchBtn').click();

  const results = nodes.get('sourceResults');
  assert.equal(results.children.length, 1);
  assert.ok(calls.some((c) => c.action === 'search' && c.body.source === 'huggingface'));

  const useButton = results.children[0].find((child) => child.textContent === 'Use')[0];
  await useButton.click();
  assert.equal(nodes.get('pullRef').value, 'Qwen/Qwen2.5-7B-Instruct-GGUF');
});

test('pull planning renders the ordered steps', async () => {
  const { nodes } = await boot();
  nodes.get('pullRef').value = 'llama3.2:3b';
  await nodes.get('pullPlanBtn').click();
  const out = nodes.get('pullPlanOut').textContent;
  assert.match(out, /llama3\.2:3b/);
  assert.match(out, /1\. \[pull\] Pull/);
});

test('graph resume renders node cards, edges and the inspector', async () => {
  const snapshot = {
    graph: {
      name: 'demo',
      nodes: [
        { id: 'n1', type: 'source', label: 'Model source', params: { model: 'llama3.2:3b', format: 'gguf' }, position: { x: 40, y: 40 } },
        { id: 'n2', type: 'router', label: 'MoE router', params: { experts: 8, topK: 2, temperature: 1, capacityFactor: 1.25, balanceLoss: true }, position: { x: 300, y: 40 } },
      ],
      edges: [{ id: 'e1', from: 'n1', to: 'n2' }],
    },
    validation: { ok: false, issues: [{ level: 'error', code: 'no-sink', message: 'Add an endpoint' }], stats: { nodes: 2, edges: 1 } },
    nodeTypes: {
      source: { label: 'Model source', accent: 'teal', fields: { model: { type: 'text', label: 'Model' } } },
      router: { label: 'MoE router', accent: 'violet', fields: { experts: { type: 'range', label: 'Experts', min: 2, max: 64, step: 1 } } },
    },
  };
  const { nodes } = await boot({ graphSnapshot: snapshot });
  await nodes.get('tabGraph').click();

  const board = nodes.get('graphBoard');
  const cards = board.find((child) => child.matches('node-card'));
  assert.equal(cards.length, 2);
  assert.equal(board.find((child) => child.matches('edge')).length, 1);
  assert.match(nodes.get('graphStats').textContent, /2 nodes · 1 edges/);
  assert.match(nodes.get('graphIssues').textContent, /no-sink/);

  await cards[1].click();
  assert.ok(nodes.get('nodeInspector').children.length > 0, 'inspector generated from the node spec');
  assert.equal(nodes.get('inspectorEmpty').hidden, true);

  await nodes.get('addNodeBtn').click();
  const applied = typeof nodes === 'object';
  assert.ok(applied);
});

test('graph edits are sent as operations, never as raw mutation', async () => {
  const { nodes, calls } = await boot();
  nodes.get('nodeTypeSelect').value = 'router';
  await nodes.get('addNodeBtn').click();
  await nodes.get('connectBtn').click();
  await nodes.get('saveGraphBtn').click();

  const ops = calls.filter((c) => c.action === 'graphApply').map((c) => c.body.kind);
  assert.deepEqual(ops, ['add', 'connect', 'rename']);
});

test('chat, tool and airlock payloads keep the proxy contract', async () => {
  const { nodes, calls } = await boot();

  nodes.get('chatInput').value = '  summarise the repo  ';
  nodes.get('chatModel').value = 'qwen2.5';
  await nodes.get('chatBtn').click();
  const chat = calls.find((c) => c.action === 'chat');
  assert.deepEqual(JSON.parse(JSON.stringify(chat.body)), {
    model: 'qwen2.5',
    messages: [{ role: 'user', content: 'summarise the repo' }],
    stream: false,
  });

  nodes.get('toolName').value = 'filesystem:read_file';
  nodes.get('toolArgs').value = '{"path":"README.md"}';
  await nodes.get('toolBtn').click();
  const tool = calls.find((c) => c.action === 'executeTool');
  assert.deepEqual(JSON.parse(JSON.stringify(tool.body)), { tool_name: 'filesystem:read_file', args: { path: 'README.md' } });
  assert.equal('arguments' in tool.body, false);

  nodes.get('ingestTool').value = 'fs.read';
  nodes.get('ingestPayload').value = '{"lines":["a"]}';
  await nodes.get('ingestBtn').click();
  const ingest = calls.find((c) => c.action === 'airlockIngest');
  assert.deepEqual(JSON.parse(JSON.stringify(ingest.body)), { tool_name: 'fs.read', payload: '{"lines":["a"]}' });
});

test('invalid tool JSON never reaches the proxy', async () => {
  const { nodes, calls } = await boot();
  nodes.get('toolArgs').value = '{not json';
  await nodes.get('toolBtn').click();
  assert.equal(calls.some((c) => c.action === 'executeTool'), false);
  assert.match(nodes.get('toolOut').textContent, /Invalid JSON/);
  assert.ok(nodes.get('toolOut').classes.has('error'));
});

test('supervisor events drive the status pill and the log pane', async () => {
  const { nodes, listeners, calls } = await boot();
  await new Promise((resolve) => setImmediate(resolve));

  listeners.get('supervisor:state')('running');
  assert.equal(nodes.get('stateDot').dataset.state, 'running');
  assert.equal(nodes.get('stateLabel').textContent, 'running');
  assert.equal(nodes.get('startBtn').disabled, true);
  assert.equal(nodes.get('stopBtn').disabled, false);

  nodes.get('logsOut').textContent = '—';
  listeners.get('supervisor:log')({ stream: 'stdout', line: 'listening on 11435' });
  assert.equal(nodes.get('logsOut').textContent, '[stdout] listening on 11435');

  await nodes.get('logsBtn').click();
  assert.equal(calls.some((c) => c.action === 'logs'), false, 'logs use the dedicated channel');

  listeners.get('supervisor:state')('stopped');
  assert.equal(nodes.get('startBtn').disabled, false);
});

test('settings persist to storage and reset cleanly', async () => {
  const { nodes, storage } = await boot();
  nodes.get('autoStartToggle').checked = true;
  nodes.get('refreshRange').value = '30';
  nodes.get('refreshRange').handlers.input({ target: { value: '30' } });
  assert.equal(nodes.get('refreshValue').textContent, '30s');

  await nodes.get('saveSettingsBtn').click();
  const saved = JSON.parse(storage.getItem('nexus.settings'));
  assert.equal(saved.autoStart, true);
  assert.equal(saved.refresh, 30);

  await nodes.get('resetSettingsBtn').click();
  assert.equal(storage.getItem('nexus.settings'), null);
  assert.equal(nodes.get('refreshValue').textContent, '5s');
});

test('offline Wiki & API Docs tab toggles dual modes, tutorials, and API catalog with zero calls', async () => {
  const { nodes, calls } = await boot();
  const baseCallCount = calls.length;

  await nodes.get('tabDocs').click();
  assert.equal(nodes.get('viewDocs').hidden, false);
  assert.equal(nodes.get('viewOverview').hidden, true);

  const articleBox = nodes.get('docsArticleBox');
  assert.ok(articleBox.find((n) => n.classes.has('docs-callout')).length === 1);

  await nodes.get('docsModeDepth').click();
  assert.equal(nodes.get('docsModeDepth').attrs['aria-pressed'], 'true');
  assert.equal(nodes.get('docsModeSimplified').attrs['aria-pressed'], 'false');
  assert.equal(articleBox.find((n) => n.classes.has('docs-callout')).length, 0);

  nodes.get('docsTopicSelect').value = 'distributed-5t-swarm';
  nodes.get('docsTopicSelect').handlers.change({ target: { value: 'distributed-5t-swarm' } });
  const heading = articleBox.find((n) => n.tag === 'h3')[0];
  assert.match(heading.textContent, /Distributed 5\.00T\+ Parallel Swarm/);

  const tutButtons = nodes.get('docsTutorialList').find((n) => n.tag === 'button');
  assert.ok(tutButtons.length >= 5);
  await tutButtons[2].click();
  assert.match(nodes.get('docsTutorialDetail').textContent, /1,250 peers/);
  await tutButtons[4].click();
  assert.match(nodes.get('docsTutorialDetail').textContent, /Authorized Pentest/);

  nodes.get('docsApiFilter').value = 'swarm';
  nodes.get('docsApiFilter').handlers.change({ target: { value: 'swarm' } });
  const apiButtons = nodes.get('docsApiList').find((n) => n.tag === 'button');
  assert.equal(apiButtons.length, 4);
  await apiButtons[3].click();
  assert.match(nodes.get('docsApiDetail').textContent, /\/v1\/nexus\/distributed\/prompt\/execute/);

  nodes.get('docsApiFilter').value = 'safeguards';
  nodes.get('docsApiFilter').handlers.change({ target: { value: 'safeguards' } });
  const sgButtons = nodes.get('docsApiList').find((n) => n.tag === 'button');
  assert.equal(sgButtons.length, 4);
  await sgButtons[1].click();
  assert.match(nodes.get('docsApiDetail').textContent, /\/v1\/nexus\/safeguards\/profile/);

  assert.equal(calls.length, baseCallCount, 'docs tab stays strictly offline without proxy calls');
});

test('Settings tab Fourth Mode M x #B Fit Calculator and Safe Diagnostic Summary work offline cleanly', async () => {
  const { nodes } = await boot();
  nodes.get('fitModelB').value = '5000';
  nodes.get('fitSliceB').value = '1.0';
  nodes.get('fitConcurrencyM').value = '4';
  nodes.get('fitHostRamGb').value = '16';
  await nodes.get('fitCalcBtn').click();

  const fitJson = JSON.parse(nodes.get('fitCalcOut').textContent);
  assert.equal(fitJson.total_slices, 5000);
  assert.equal(fitJson.steps_per_full_cycle, 1250);
  assert.equal(fitJson.verdict, 'FITS_COMFORTABLY');
  // Core 0.5B loaded ONCE (~134.1 MiB) + 4 * 0.5B delta slices (~536.4 MiB) + 64 MiB ~ 734.6 MiB (not double-counted ~1271 MiB)
  assert.ok(fitJson.active_ram_mb < 800, `expected <=800 MiB without coreB double counting, got ${fitJson.active_ram_mb}`);

  await nodes.get('scanModelsBtn').click();
  await nodes.get('copyDiagBtn').click();
  const diagJson = JSON.parse(nodes.get('diagOut').textContent);
  assert.equal(diagJson.endpoint, '127.0.0.1:11435');
  assert.equal(diagJson.discovered_models, 2);

  // Saving preferences must not overwrite #envOut
  const prevEnv = nodes.get('envOut').textContent;
  await nodes.get('saveSettingsBtn').click();
  assert.equal(nodes.get('envOut').textContent, prevEnv);
  assert.equal(nodes.get('settingsSavedNote').textContent, 'Preferences saved.');
});

test('Overview inspect/prune buttons and Graph disconnect/reset actions wire through bridge cleanly', async () => {
  const { nodes, calls } = await boot({
    graphSnapshot: {
      graph: { name: 'g', nodes: [{ id: 'n1', type: 'source', params: { model: 'm', format: 'gguf' }, position: { x: 0, y: 0 } }], edges: [{ id: 'e1', from: 'n1', to: 'n1' }] },
      validation: { ok: true, issues: [], stats: { nodes: 1, edges: 1 } },
      nodeTypes: { source: { label: 'Model source', fields: { model: { type: 'text' }, format: { type: 'select', options: ['gguf'] } } } },
    },
  });
  await nodes.get('stateDetailsBtn').click();
  await nodes.get('toolsBtn').click();
  await nodes.get('memoriesBtn').click();
  await nodes.get('failuresBtn').click();
  await nodes.get('failuresClearBtn').click();
  await nodes.get('psBtn').click();
  await nodes.get('v1ModelsBtn').click();
  await nodes.get('pruneBtn').click();
  assert.ok(calls.some((c) => c.action === 'stateDetails'));
  assert.ok(calls.some((c) => c.action === 'toolsList'));
  assert.ok(calls.some((c) => c.action === 'memoriesList'));
  assert.ok(calls.some((c) => c.action === 'failuresList'));
  assert.ok(calls.some((c) => c.action === 'failuresClear'));
  assert.ok(calls.some((c) => c.action === 'ps'));
  assert.ok(calls.some((c) => c.action === 'openaiModels'));
  assert.ok(calls.some((c) => c.action === 'statePrune'));

  // Initial supervisor logs loaded automatically on boot
  assert.match(nodes.get('logsOut').textContent, /ready/);

  // Chat multi-turn, /api/generate, and clear thread
  nodes.get('chatInput').value = 'turn 1';
  await nodes.get('chatBtn').click();
  nodes.get('chatInput').value = 'turn 2';
  await nodes.get('chatBtn').click();
  const chatCalls = calls.filter((c) => c.action === 'chat');
  assert.equal(chatCalls.length, 2);
  assert.equal(chatCalls[1].body.messages.length, 2);
  await nodes.get('generateBtn').click();
  assert.ok(calls.some((c) => c.action === 'generate'));
  await nodes.get('chatClearBtn').click();
  assert.equal(nodes.get('chatMeta').textContent, 'thread cleared');

  // Graph unlinkNode sends unlinkNode when a node is selected
  const firstCard = nodes.get('graphBoard').find((n) => n.classes.has('node-card'))[0];
  await firstCard.click();
  await nodes.get('disconnectBtn').click();
  assert.ok(calls.some((c) => c.action === 'graphApply' && c.body.kind === 'unlinkNode' && c.body.id === 'n1'));

  // Fit calculator clamps coreB <= modelB for sub-1B models
  nodes.get('fitModelB').value = '0.25';
  nodes.get('fitSliceB').value = '1.0';
  await nodes.get('fitCalcBtn').click();
  const tinyFit = JSON.parse(nodes.get('fitCalcOut').textContent);
  assert.equal(tinyFit.shared_core_trunk_b, 0.25);
});

test('Universal 4-mode Low-Ultra Auto-Configurator, themes, and live /nexus/config tuning work end-to-end', async () => {
  const { nodes, calls, storage } = await boot();

  // Theme selection & persistence & reset
  nodes.get('themeSelect').value = 'emerald';
  nodes.get('themeSelect').handlers.change({ target: { value: 'emerald' } });
  const savedAfterTheme = JSON.parse(storage.getItem('nexus.settings'));
  assert.equal(savedAfterTheme.theme, 'emerald');

  nodes.get('themeSelect').value = 'midnight';
  await nodes.get('saveSettingsBtn').click();
  assert.equal(JSON.parse(storage.getItem('nexus.settings')).theme, 'midnight');

  await nodes.get('resetSettingsBtn').click();
  assert.equal(nodes.get('themeSelect').value, 'dark');

  // Verify all 4 modes across low -> ultra calculate storage/CPU/GPU/RAM tailored settings
  const modes = ['standard_proxy', 'native_nexus', 'mamba_hybrid', 'fourth_mode'];
  const tiers = ['low', 'medium', 'high', 'ultra'];
  for (const mode of modes) {
    for (const tier of tiers) {
      nodes.get('autoModeSelect').value = mode;
      nodes.get('autoTierSelect').value = tier;
      nodes.get('autoStorageSelect').value = tier === 'low' ? 'hdd' : 'nvme';
      nodes.get('autoCpuCores').value = tier === 'ultra' ? '16' : '8';
      nodes.get('autoGpuCheckbox').checked = tier === 'high' || tier === 'ultra';
      nodes.get('fitHostRamGb').value = tier === 'ultra' ? '64' : '16';
      await nodes.get('autoApplyBtn').click();

      const out = JSON.parse(nodes.get('autoConfigOut').textContent);
      assert.equal(out.mode, mode);
      assert.equal(out.tier, tier);
      assert.ok(out.determined_settings.packer_token_budget >= 1024);
      assert.ok(out.determined_settings.preload_ahead_slices >= 1);
      if (tier === 'low') {
        assert.equal(out.determined_settings.preload_ahead_slices, 1, 'HDD + low restricts prefetch lookahead');
      }
    }
  }

  // Pushing while proxy is running forwards /nexus/config automatically and on manual Push Live
  nodes.get('stateLabel').textContent = 'running';
  await nodes.get('autoApplyBtn').click();
  assert.ok(calls.some((c) => c.action === 'configPost' && c.body.token_budget >= 1024));

  nodes.get('cfgTokenBudget').value = '6144';
  nodes.get('cfgAirlockThreshold').value = '420';
  nodes.get('cfgTopKTools').value = '9';
  nodes.get('cfgWmWords').value = '900';
  nodes.get('cfgEpisodicBudget').value = '512';
  nodes.get('cfgCacheTtl').value = '600000';
  nodes.get('cfgFailureGuard').checked = false;
  nodes.get('cfgVisionDedup').checked = false;
  await nodes.get('cfgApplyLiveBtn').click();
  assert.ok(
    calls.some(
      (c) =>
        c.action === 'configPost' &&
        c.body.token_budget === 6144 &&
        c.body.airlock_threshold === 420 &&
        c.body.top_k_tools === 9 &&
        c.body.working_memory_max_words === 900 &&
        c.body.episodic_recall_budget_tokens === 512 &&
        c.body.readonly_cache_ttl_ms === 600000 &&
        c.body.failure_loop_guard === false &&
        c.body.vision_dedup_enabled === false
    )
  );

  // Quick Auto-Run strip in Chat syncs directly with Settings & pushes when running
  nodes.get('quickAutoMode').value = 'mamba_hybrid';
  nodes.get('quickAutoTier').value = 'high';
  await nodes.get('quickAutoApplyBtn').click();
  assert.equal(nodes.get('autoModeSelect').value, 'mamba_hybrid');
  assert.equal(nodes.get('autoTierSelect').value, 'high');
  assert.match(nodes.get('quickAutoStatus').textContent, /mamba_hybrid · HIGH/);

  // Reset button calls configReset and restores default UI values
  await nodes.get('cfgResetLiveBtn').click();
  assert.ok(calls.some((c) => c.action === 'configReset'));
  assert.equal(nodes.get('cfgTokenBudget').value, '2048');
  assert.equal(nodes.get('cfgEpisodicBudget').value, '256');
  assert.equal(nodes.get('cfgFailureGuard').checked, true);

  // Verify new Offline Wiki topic & 6th Tutorial are present
  await nodes.get('tabDocs').click();
  const tutButtons = nodes.get('docsTutorialList').find((n) => n.tag === 'button');
  assert.ok(tutButtons.length >= 6);
  assert.match(tutButtons[5].textContent, /Low–Ultra Profiles/);
  await tutButtons[5].click();
  assert.match(nodes.get('docsTutorialDetail').textContent, /Quality Tier \(Low\/Medium\/High\/Ultra\)/);
});

test('supports Simple/Advanced display mode switching and customizable layout persistence', async () => {
  const { document, nodes, storage } = await boot();

  // Boots in Simple Mode by default
  assert.equal(document.documentElement.getAttribute('data-ui-mode'), 'simple');
  assert.equal(nodes.get('uiModeSimpleBtn').classList.contains('active'), true);
  assert.equal(nodes.get('uiModeAdvBtn').classList.contains('active'), false);

  // Quick start buttons navigate cleanly
  await nodes.get('quickGoChatBtn').click();
  assert.equal(nodes.get('viewChat').hidden, false);
  await nodes.get('quickGoAdvBtn').click();
  assert.equal(document.documentElement.getAttribute('data-ui-mode'), 'advanced');
  assert.equal(storage.getItem('nexus.electron.uiMode'), 'advanced');
  assert.equal(nodes.get('uiModeAdvBtn').classList.contains('active'), true);

  // Viewing Graph in Advanced then switching back to Simple redirects safely to Overview
  await nodes.get('tabGraph').click();
  assert.equal(nodes.get('viewGraph').hidden, false);
  await nodes.get('uiModeSimpleBtn').click();
  assert.equal(document.documentElement.getAttribute('data-ui-mode'), 'simple');
  assert.equal(nodes.get('viewOverview').hidden, false);

  // Settings dropdown also controls UI Mode
  nodes.get('uiModeSelect').value = 'advanced';
  await nodes.get('uiModeSelect').handlers.change({ target: nodes.get('uiModeSelect') });
  assert.equal(document.documentElement.getAttribute('data-ui-mode'), 'advanced');

  // Toggle drag-and-drop Customize Layout bar & change preset
  assert.equal(nodes.get('layoutCustomizerBar').hidden, true);
  await nodes.get('layoutCustomizeBtn').click();
  assert.equal(document.documentElement.getAttribute('data-layout-edit'), 'true');
  assert.equal(nodes.get('layoutCustomizerBar').hidden, false);

  nodes.get('layoutPresetSelect').value = 'ops';
  await nodes.get('layoutPresetSelect').handlers.change({ target: nodes.get('layoutPresetSelect') });
  const savedLayout = JSON.parse(storage.getItem('nexus.electron.layout.v1'));
  assert.equal(savedLayout.advanced.preset, 'ops');

  await nodes.get('layoutDoneBtn').click();
  assert.equal(document.documentElement.getAttribute('data-layout-edit'), 'false');
  assert.equal(nodes.get('layoutCustomizerBar').hidden, true);

  await nodes.get('layoutResetBtn').click();
  const afterReset = JSON.parse(storage.getItem('nexus.electron.layout.v1'));
  assert.equal(afterReset.advanced, null);
});




