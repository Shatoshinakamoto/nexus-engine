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

const PROXY_HOST = process.env.NEXUS_DESKTOP_PROXY_HOST || '127.0.0.1';
const PROXY_PORT = Number(process.env.NEXUS_PROXY_PORT || 11435);
const PROXY_BIN = process.env.NEXUS_PROXY_BIN || 'nexus-proxy';
const MOCK = process.env.NEXUS_MOCK_OLLAMA ?? '1';

const proxy = createProxyClient({ baseUrl: `http://${PROXY_HOST}:${PROXY_PORT}` });
const supervisor = createSupervisor({
  binaryPath: PROXY_BIN,
  args: ['--host', PROXY_HOST, '--port', String(PROXY_PORT)],
  env: { NEXUS_MOCK_OLLAMA: MOCK },
  healthUrl: `http://${PROXY_HOST}:${PROXY_PORT}/health`,
});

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

function registerIpc() {
  ipcMain.handle('supervisor:start', () => supervisor.start());
  ipcMain.handle('supervisor:stop', () => supervisor.stop());
  ipcMain.handle('supervisor:status', () => supervisor.snapshot());
  ipcMain.handle('supervisor:logs', () => supervisor.logs);

  ipcMain.handle('proxy:call', async (_event, request) => {
    try {
      assertChannel('proxy:call');
      if (!request || typeof request !== 'object') {
        return { ok: false, error: 'Malformed request' };
      }
      const method = resolveProxyMethod(request.action);
      const body = clampPayload(request.body);
      const data = body === null ? await proxy[method]() : await proxy[method](body);
      return { ok: true, data };
    } catch (error) {
      if (error instanceof ProxyError) {
        return { ok: false, error: error.message, status: error.status };
      }
      return { ok: false, error: error.message || 'Unknown proxy error' };
    }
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
