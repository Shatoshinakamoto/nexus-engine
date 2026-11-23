/**
 * File: desktop/src/preload.js
 * Purpose: Minimal, allow-listed bridge between the sandboxed renderer and the
 *          main process. No Node primitives are exposed to page scripts.
 */

'use strict';

const { contextBridge, ipcRenderer } = require('electron');

const EVENTS = new Set(['supervisor:state', 'supervisor:log', 'proxy:health']);

contextBridge.exposeInMainWorld('nexus', {
  call: (action, body) => ipcRenderer.invoke('proxy:call', { action, body }),
  start: () => ipcRenderer.invoke('supervisor:start'),
  stop: () => ipcRenderer.invoke('supervisor:stop'),
  status: () => ipcRenderer.invoke('supervisor:status'),
  logs: () => ipcRenderer.invoke('supervisor:logs'),
  models: () => ipcRenderer.invoke('models:scan'),
  sources: () => ipcRenderer.invoke('catalog:sources'),
  search: (source, query) => ipcRenderer.invoke('catalog:search', { source, query }),
  plan: (payload) => ipcRenderer.invoke('catalog:plan', payload),
  graphGet: () => ipcRenderer.invoke('graph:get'),
  graphApply: (op) => ipcRenderer.invoke('graph:apply', op),
  toolkitsCatalog: (payload) => ipcRenderer.invoke('toolkits:catalog', payload),
  quorumsManage: (payload) => ipcRenderer.invoke('quorums:manage', payload),
  openExternal: (url) => ipcRenderer.invoke('shell:openExternal', url),
  on(event, handler) {
    if (!EVENTS.has(event) || typeof handler !== 'function') return () => {};
    const listener = (_e, payload) => handler(payload);
    ipcRenderer.on(event, listener);
    return () => ipcRenderer.removeListener(event, listener);
  },
});
