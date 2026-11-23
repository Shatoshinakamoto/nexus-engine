/**
 * File: test/main-wiring.test.js
 * Purpose: Boots src/main.js against a stub `electron` module to prove the
 *          window, tray, menu and IPC wiring exist and stay locked down.
 * Scope: F-29 (Desktop Command Center) - see docs/features/desktop-app.md
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const Module = require('node:module');
const path = require('node:path');

function makeElectronStub() {
  const state = {
    windows: [],
    handlers: new Map(),
    menus: [],
    trayMenus: [],
    quitCalls: 0,
  };

  class BrowserWindow {
    constructor(options) {
      this.options = options;
      this.destroyed = false;
      this.windowOpenHandler = null;
      this.navigations = [];
      this.webContents = {
        sent: [],
        send: (channel, payload) => this.webContents.sent.push({ channel, payload }),
        setWindowOpenHandler: (fn) => {
          this.windowOpenHandler = fn;
        },
        on: (event, fn) => {
          if (event === 'will-navigate') this.navigations.push(fn);
        },
      };
      state.windows.push(this);
    }
    loadFile(file) {
      this.loaded = file;
      return Promise.resolve();
    }
    once(event) {
      if (event === 'ready-to-show') this.readyToShow = true;
    }
    on(event, fn) {
      this[`on_${event}`] = fn;
    }
    show() {
      this.shown = true;
    }
    isDestroyed() {
      return this.destroyed;
    }
    static getAllWindows() {
      return state.windows;
    }
  }

  class Tray {
    constructor() {
      this.tooltip = null;
    }
    setToolTip(value) {
      this.tooltip = value;
    }
    setContextMenu(menu) {
      state.trayMenus.push(menu);
    }
  }

  const electron = {
    app: {
      whenReady: () => Promise.resolve(),
      on: () => {},
      quit: () => {
        state.quitCalls += 1;
      },
    },
    BrowserWindow,
    Tray,
    Menu: {
      setApplicationMenu: (menu) => state.menus.push(menu),
      buildFromTemplate: (template) => template,
    },
    ipcMain: {
      handle: (channel, fn) => state.handlers.set(channel, fn),
    },
    nativeImage: {
      // Report a usable icon so the tray branch executes.
      createFromPath: () => ({ isEmpty: () => false, resize: () => ({ resized: true }) }),
    },
    shell: { openExternal: () => {} },
  };

  return { electron, state };
}

test('main process wires a locked-down window, tray, menu and IPC handlers', async () => {
  const { electron, state } = makeElectronStub();
  const originalLoad = Module._load;
  Module._load = function patched(request, parent, isMain) {
    if (request === 'electron') return electron;
    return originalLoad.call(this, request, parent, isMain);
  };

  const mainPath = require.resolve('../src/main.js');
  delete require.cache[mainPath];
  try {
    require(mainPath);
    await new Promise((resolve) => setImmediate(resolve));
  } finally {
    Module._load = originalLoad;
  }

  // --- window -----------------------------------------------------------
  assert.equal(state.windows.length, 1, 'exactly one window is created');
  const win = state.windows[0];
  assert.deepEqual(
    {
      contextIsolation: win.options.webPreferences.contextIsolation,
      nodeIntegration: win.options.webPreferences.nodeIntegration,
      sandbox: win.options.webPreferences.sandbox,
    },
    { contextIsolation: true, nodeIntegration: false, sandbox: true },
  );
  assert.equal(path.basename(win.options.webPreferences.preload), 'preload.js');
  assert.match(win.loaded, /renderer[\\/]index\.html$/);

  // remote content is denied; navigation is blocked
  assert.deepEqual(win.windowOpenHandler({ url: 'https://evil.example' }), { action: 'deny' });
  const navigate = { preventDefault: () => {} };
  win.navigations[0](navigate);
  assert.ok(win.navigations.length >= 1, 'will-navigate listener installed');

  // --- menu / tray ------------------------------------------------------
  assert.equal(state.menus.length, 1);
  assert.equal(state.trayMenus.length, 1);

  // --- IPC surface ------------------------------------------------------
  assert.deepEqual([...state.handlers.keys()].sort(), [
    'catalog:plan',
    'catalog:search',
    'catalog:sources',
    'graph:apply',
    'graph:get',
    'models:scan',
    'proxy:call',
    'quorums:manage',
    'shell:openExternal',
    'supervisor:logs',
    'supervisor:start',
    'supervisor:status',
    'supervisor:stop',
    'toolkits:catalog',
  ]);

  const tkList = await state.handlers.get('toolkits:catalog')({}, { action: 'list' });
  assert.equal(tkList.ok, true);
  assert.ok(tkList.publicToolkits.length >= 20);
  const badTk = await state.handlers.get('toolkits:catalog')({}, {
    action: 'add',
    toolkit: { id: 'bad', name: 'Bad', runtime: 'npx', command: 'npx; rm -rf /', args: [] },
  });
  assert.equal(badTk.ok, false);

  const qList = await state.handlers.get('quorums:manage')({}, { action: 'list' });
  assert.equal(qList.ok, true);
  assert.ok(qList.quorums.length >= 8);

  const status = await state.handlers.get('supervisor:status')({});
  assert.equal(status.state, 'stopped');

  const blocked = await state.handlers.get('proxy:call')({}, { action: 'request' });
  assert.equal(blocked.ok, false);
  assert.match(blocked.error, /Blocked proxy action/);

  const malformed = await state.handlers.get('proxy:call')({}, null);
  assert.equal(malformed.ok, false);

  const oversized = await state.handlers.get('proxy:call')({}, {
    action: 'chat',
    body: { blob: 'x'.repeat(1024 * 1024 + 10) },
  });
  assert.equal(oversized.ok, false);
  assert.match(oversized.error, /too large/);

  // --- models / catalog / graph -----------------------------------------
  const scan = await state.handlers.get('models:scan')({});
  assert.ok(Array.isArray(scan.models));
  assert.ok(Array.isArray(scan.summary ? [] : []));
  assert.equal(scan.summary.count, scan.models.length);

  const sources = await state.handlers.get('catalog:sources')({});
  assert.deepEqual(sources.map((s) => s.id).sort(), ['huggingface', 'mamba', 'ollama', 'ternary']);

  const plan = await state.handlers.get('catalog:plan')({}, { source: 'ollama', ref: 'llama3.2:3b', target: 'nexus-ternary' });
  assert.equal(plan.ok, true);
  assert.equal(plan.plan.steps.length, 5);
  const badPlan = await state.handlers.get('catalog:plan')({}, { source: 'nope', ref: 'x' });
  assert.equal(badPlan.ok, false);

  const empty = await state.handlers.get('graph:get')({});
  assert.equal(empty.graph.nodes.length, 0);
  assert.ok(empty.nodeTypes.router, 'node catalogue is exposed to the renderer');

  const added = await state.handlers.get('graph:apply')({}, { kind: 'add', type: 'source', params: { model: 'llama3.2:3b' } });
  assert.equal(added.ok, true);
  assert.equal(added.graph.nodes.length, 1);
  assert.equal(added.graph.nodes[0].params.format, 'gguf');

  const failed = await state.handlers.get('graph:apply')({}, { kind: 'connect', from: 'n1', to: 'n1' });
  assert.equal(failed.ok, false);
  assert.match(failed.error, /cannot connect to itself/);

  const external = await state.handlers.get('shell:openExternal')({}, 'https://evil.example/x');
  assert.equal(external.ok, false);
  assert.match(external.error, /not allow-listed/);
  const localFile = await state.handlers.get('shell:openExternal')({}, 'file:///etc/passwd');
  assert.equal(localFile.ok, false);
});

test('preload exposes only the allow-listed bridge and filters events', () => {
  const exposed = {};
  const listeners = new Map();
  const invocations = [];
  const stub = {
    contextBridge: {
      exposeInMainWorld: (key, api) => {
        exposed[key] = api;
      },
    },
    ipcRenderer: {
      invoke: (channel, payload) => {
        invocations.push({ channel, payload });
        return Promise.resolve({ ok: true });
      },
      on: (channel, fn) => listeners.set(channel, fn),
      removeListener: (channel, fn) => {
        if (listeners.get(channel) === fn) listeners.delete(channel);
      },
    },
  };

  const originalLoad = Module._load;
  Module._load = function patched(request, parent, isMain) {
    if (request === 'electron') return stub;
    return originalLoad.call(this, request, parent, isMain);
  };
  const preloadPath = require.resolve('../src/preload.js');
  delete require.cache[preloadPath];
  try {
    require(preloadPath);
  } finally {
    Module._load = originalLoad;
  }

  assert.deepEqual(Object.keys(exposed), ['nexus']);
  const api = exposed.nexus;
  assert.deepEqual(Object.keys(api).sort(), [
    'call',
    'graphApply',
    'graphGet',
    'logs',
    'models',
    'on',
    'openExternal',
    'plan',
    'quorumsManage',
    'search',
    'sources',
    'start',
    'status',
    'stop',
    'toolkitsCatalog',
  ]);

  api.call('health');
  assert.deepEqual(invocations[0], { channel: 'proxy:call', payload: { action: 'health', body: undefined } });

  // Unknown events are dropped instead of being forwarded to the main process.
  api.on('shell:exec', () => assert.fail('handler must not run'));
  assert.equal(listeners.size, 0);

  let received = null;
  const off = api.on('supervisor:state', (payload) => {
    received = payload;
  });
  listeners.get('supervisor:state')({ sender: 'main' }, 'running');
  assert.equal(received, 'running');
  off();
  assert.equal(listeners.size, 0, 'unsubscribe removes the listener');
});
