/**
 * File: desktop/src/lib/ipc-guard.js
 * Purpose: Validation helpers shared by the Electron main process and its
 *          tests. Keeps the renderer from reaching arbitrary IPC channels or
 *          proxy routes, and bounds payload sizes.
 *
 * Security:
 *  - Channel names and proxy actions are allow-lists, never patterns supplied
 *    by the renderer.
 *  - Request bodies are JSON-serialised in the main process and rejected above
 *    a hard byte ceiling, so a compromised renderer cannot exhaust memory.
 */

'use strict';

const ALLOWED_CHANNELS = new Set([
  'proxy:call',
  'supervisor:start',
  'supervisor:stop',
  'supervisor:status',
  'supervisor:logs',
  'models:scan',
  'catalog:sources',
  'catalog:search',
  'catalog:plan',
  'graph:get',
  'graph:apply',
  'toolkits:catalog',
  'quorums:manage',
  'shell:openExternal',
]);

/** Maps renderer-facing action names onto ProxyClient methods. */
const PROXY_ACTIONS = {
  health: 'health',
  stateSummary: 'stateSummary',
  stateDetails: 'stateDetails',
  statePrune: 'statePrune',
  memoriesList: 'memoriesList',
  memoriesUpsert: 'memoriesUpsert',
  memoriesDelete: 'memoriesDelete',
  failuresList: 'failuresList',
  failuresClear: 'failuresClear',
  toolsList: 'toolsList',
  toolsRoute: 'toolsRoute',
  artifactsList: 'artifactsList',
  airlockQuery: 'airlockQuery',
  graphGet: 'graphGet',
  packerPreview: 'packerPreview',
  tags: 'tags',
  ps: 'ps',
  openaiModels: 'openaiModels',
  airlockIngest: 'airlockIngest',
  executeTool: 'executeTool',
  executeWorkflow: 'executeWorkflow',
  chat: 'chat',
  generate: 'generate',
  openaiChat: 'openaiChat',
  embed: 'embed',
  configGet: 'configGet',
  configPost: 'configPost',
  configReset: 'configReset',
};

const DEFAULT_MAX_BODY_BYTES = 1024 * 1024; // 1 MiB

class IpcGuardError extends Error {
  constructor(message) {
    super(message);
    this.name = 'IpcGuardError';
  }
}

function assertChannel(channel) {
  if (typeof channel !== 'string' || !ALLOWED_CHANNELS.has(channel)) {
    throw new IpcGuardError(`Blocked IPC channel: ${String(channel)}`);
  }
  return channel;
}

function resolveProxyMethod(action) {
  if (typeof action !== 'string' || !Object.hasOwn(PROXY_ACTIONS, action)) {
    throw new IpcGuardError(`Blocked proxy action: ${String(action)}`);
  }
  return PROXY_ACTIONS[action];
}

function clampPayload(body, maxBytes = DEFAULT_MAX_BODY_BYTES) {
  if (body === undefined || body === null) return null;
  if (typeof body !== 'object' || Array.isArray(body)) {
    throw new IpcGuardError('Proxy payload must be a plain object');
  }
  const serialised = JSON.stringify(body);
  const bytes = Buffer.byteLength(serialised, 'utf8');
  if (bytes > maxBytes) {
    throw new IpcGuardError(`Proxy payload too large: ${bytes} > ${maxBytes} bytes`);
  }
  return body;
}

module.exports = {
  ALLOWED_CHANNELS,
  PROXY_ACTIONS,
  DEFAULT_MAX_BODY_BYTES,
  IpcGuardError,
  assertChannel,
  resolveProxyMethod,
  clampPayload,
};
