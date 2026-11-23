/**
 * File: desktop/src/main.js
 * Purpose: Electron main process for the NEXUS Command Center.
 *          Owns the window, the tray, the nexus-proxy supervisor and the IPC
 *          bridge that the renderer uses.
 *
 * Security:
 *  - contextIsolation on, nodeIntegration off, sandboxed renderer.
 *  - No remote content: the window only ever loads the bundled renderer.
 *  - Navigation and window.open are denied; IPC channels and proxy actions are
 *    allow-listed in lib/ipc-guard.js.
 */

'use strict';

const path = require('node:path');
const { app, BrowserWindow, Menu, Tray, ipcMain, nativeImage, shell } = require('electron');

const { createProxyClient, ProxyError } = require('./lib/proxy-client.js');
const { createSupervisor } = require('./lib/supervisor.js');
const { assertChannel, clampPayload, resolveProxyMethod } = require('./lib/ipc-guard.js');
const { scanModels, DEFAULT_ROOTS } = require('./lib/model-registry.js');
const catalog = require('./lib/catalog.js');
const { createGraphSession } = require('./lib/graph-session.js');

const PROXY_HOST = process.env.NEXUS_DESKTOP_PROXY_HOST || '127.0.0.1';
const PROXY_PORT = Number(process.env.NEXUS_PROXY_PORT || 11435);
const PROXY_BIN = process.env.NEXUS_PROXY_BIN || 'nexus-proxy';
const MOCK = process.env.NEXUS_MOCK_OLLAMA ?? '1';
const supervisorEnv = { NEXUS_MOCK_OLLAMA: MOCK };
for (const key of ['NEXUS_MOCK_TOOLS', 'NEXUS_ALLOW_WRITE_TOOLS', 'NEXUS_FS_ROOT']) {
  if (typeof process.env[key] === 'string' && process.env[key].length > 0) {
    supervisorEnv[key] = process.env[key];
  }
}

const proxy = createProxyClient({ baseUrl: `http://${PROXY_HOST}:${PROXY_PORT}` });
const supervisor = createSupervisor({
  binaryPath: PROXY_BIN,
  args: ['--host', PROXY_HOST, '--port', String(PROXY_PORT)],
  env: supervisorEnv,
  healthUrl: `http://${PROXY_HOST}:${PROXY_PORT}/health`,
});

let graphSession = null;
let mainWindow = null;
let tray = null;
let quitting = false;

function broadcast(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1180,
    height: 820,
    minWidth: 720,
    minHeight: 520,
    show: false,
    backgroundColor: '#080c17',
    title: 'NEXUS Command Center',
    icon: path.join(__dirname, 'renderer', 'icon.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      spellcheck: false,
    },
  });

  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  mainWindow.once('ready-to-show', () => mainWindow.show());

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\/github\.com\//.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  mainWindow.webContents.on('will-navigate', (event) => event.preventDefault());

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

function buildMenu() {
  const template = [
    {
      label: 'NEXUS',
      submenu: [
        { role: 'reload' },
        { role: 'toggleDevTools' },
        { type: 'separator' },
        { role: 'quit' },
      ],
    },
    {
      label: 'Proxy',
      submenu: [
        { label: 'Start', click: () => supervisor.start().catch(() => {}) },
        { label: 'Stop', click: () => supervisor.stop().catch(() => {}) },
        { label: 'Restart', click: () => supervisor.stop().then(() => supervisor.start()).catch(() => {}) },
      ],
    },
    { role: 'editMenu' },
    { role: 'viewMenu' },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function createTray() {
  const icon = nativeImage.createFromPath(path.join(__dirname, 'renderer', 'icon.png'));
  if (icon.isEmpty()) return;
  tray = new Tray(icon.resize({ width: 18, height: 18 }));
  tray.setToolTip('NEXUS Command Center');
  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: 'Open window', click: () => (mainWindow ? mainWindow.show() : createWindow()) },
      { label: 'Proxy health', click: () => proxy.health().then((body) => broadcast('proxy:health', body)).catch(() => {}) },
      { type: 'separator' },
      { label: 'Quit', click: () => app.quit() },
    ]),
  );
}

function modelRoots() {
  const raw = process.env.NEXUS_MODEL_DIRS;
  if (!raw) return DEFAULT_ROOTS;
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);
}

/**
 * Fetch a catalog search URL. Only allow-listed hosts for the requested source
 * may be contacted, and the response size is capped.
 */
async function catalogSearch(sourceId, query) {
  const request = catalog.searchRequest(sourceId, query);
  if (!request.available) {
    return { ok: false, reason: request.reason, items: [], browseUrl: request.browseUrl || null };
  }
  catalog.assertHostAllowed(sourceId, request.url);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch(request.url, {
      method: request.method || 'GET',
      headers: request.headers || {},
      signal: controller.signal,
      redirect: 'error',
    });
    if (!response.ok) {
      return { ok: false, reason: `Upstream returned HTTP ${response.status}`, items: [] };
    }
    const body = await response.json();
    return { ok: true, items: catalog.normalize(sourceId, body), reason: null };
  } catch (error) {
    const reason = error.name === 'AbortError' ? 'Search timed out after 8s' : error.message;
    return { ok: false, reason, items: [] };
  } finally {
    clearTimeout(timer);
  }
}

function registerIpc() {
  const userData =
    typeof app.getPath === 'function' ? app.getPath('userData') : null;
  graphSession = createGraphSession({
    filePath: userData ? path.join(userData, 'swarm-graph.json') : null,
  });
  graphSession.reload();

  ipcMain.handle('models:scan', (_event, payload) => {
    assertChannel('models:scan');
    const customRoots =
      payload && Array.isArray(payload.roots)
        ? payload.roots.map((r) => String(r).trim()).filter(Boolean).slice(0, 16)
        : [];
    return scanModels({ roots: customRoots.length > 0 ? customRoots : modelRoots() });
  });
  ipcMain.handle('catalog:sources', () => {
    assertChannel('catalog:sources');
    return catalog.listSources();
  });
  ipcMain.handle('catalog:search', (_event, payload) => {
    assertChannel('catalog:search');
    return catalogSearch(String((payload && payload.source) || ''), (payload && payload.query) || '');
  });
  ipcMain.handle('catalog:plan', (_event, payload) => {
    assertChannel('catalog:plan');
    try {
      return {
        ok: true,
        plan: catalog.pullPlan(payload && payload.source, payload && payload.ref, {
          targetFormat: payload && payload.target,
        }),
      };
    } catch (error) {
      return { ok: false, error: error.message };
    }
  });
  ipcMain.handle('graph:get', (_event, opts) => {
    assertChannel('graph:get');
    return opts && opts.reload ? graphSession.reload() : graphSession.snapshot();
  });
  ipcMain.handle('graph:apply', (_event, op) => {
    assertChannel('graph:apply');
    return graphSession.apply(op);
  });
  ipcMain.handle('shell:openExternal', (_event, url) => {
    assertChannel('shell:openExternal');
    try {
      const parsed = new URL(String(url));
      if (parsed.protocol !== 'https:') return { ok: false, error: 'Only https links are opened' };
      if (!['ollama.com', 'huggingface.co', 'github.com'].includes(parsed.hostname)) {
        return { ok: false, error: `Host ${parsed.hostname} is not allow-listed` };
      }
      shell.openExternal(parsed.toString());
      return { ok: true };
    } catch (error) {
      return { ok: false, error: error.message };
    }
  });

  ipcMain.handle('supervisor:start', () => {
    assertChannel('supervisor:start');
    return supervisor.start();
  });
  ipcMain.handle('supervisor:stop', () => {
    assertChannel('supervisor:stop');
    return supervisor.stop();
  });
  ipcMain.handle('supervisor:status', () => {
    assertChannel('supervisor:status');
    return supervisor.snapshot();
  });
  ipcMain.handle('supervisor:logs', () => {
    assertChannel('supervisor:logs');
    return supervisor.logs;
  });

  ipcMain.handle('proxy:call', async (_event, request) => {
    try {
      assertChannel('proxy:call');
      if (!request || typeof request !== 'object') {
        return { ok: false, error: 'Malformed request' };
      }
      const method = resolveProxyMethod(request.action);
      const body = clampPayload(request.body);
      if (typeof proxy.invokeWithHeaders === 'function') {
        const result = await proxy.invokeWithHeaders(method, body === null ? undefined : body);
        return { ok: true, data: result.data, headers: result.headers };
      }
      const data = body === null ? await proxy[method]() : await proxy[method](body);
      const headers = typeof proxy.getLastHeaders === 'function' ? proxy.getLastHeaders() : {};
      return { ok: true, data, headers };
    } catch (error) {
      if (error instanceof ProxyError) {
        return { ok: false, error: error.message, status: error.status };
      }
      return { ok: false, error: error.message || 'Unknown proxy error' };
    }
  });

  const { createToolkitStore } = require('./lib/toolkits');
  const toolkitStore = createToolkitStore();
  ipcMain.handle('toolkits:catalog', (_event, payload) => {
    assertChannel('toolkits:catalog');
    return toolkitStore.handleToolkitsAction(payload || {});
  });
  ipcMain.handle('quorums:manage', (_event, payload) => {
    assertChannel('quorums:manage');
    return toolkitStore.handleQuorumsAction(payload || {});
  });
}

app.whenReady().then(() => {
  registerIpc();
  buildMenu();
  createWindow();
  createTray();

  supervisor.on('state', (state) => broadcast('supervisor:state', state));
  supervisor.on('log', (entry) => broadcast('supervisor:log', entry));

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

app.on('before-quit', (event) => {
  if (quitting) return;
  quitting = true;
  event.preventDefault();
  supervisor
    .stop()
    .catch(() => {})
    .finally(() => app.quit());
});
