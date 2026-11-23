/**
 * File: desktop/src/lib/proxy-client.js
 * Purpose: Thin, dependency-free client for the nexus-proxy HTTP surface.
 *
 * Security:
 *  - Only loopback hosts are accepted by default (`allowRemote` must be set
 *    explicitly), matching the proxy's loopback-only bind defaults.
 *  - Every request is bounded by a timeout so the UI never hangs on a wedged
 *    upstream.
 *  - Error bodies are normalised into `{ error, status }` and never echoed
 *    verbatim into the DOM by the renderer.
 */

'use strict';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

class ProxyError extends Error {
  constructor(message, { status = 0, body = null } = {}) {
    super(message);
    this.name = 'ProxyError';
    this.status = status;
    this.body = body;
  }
}

/**
 * @param {{ baseUrl?: string, timeoutMs?: number, fetchImpl?: Function, allowRemote?: boolean }} [options]
 */
function createProxyClient(options = {}) {
  const baseUrl = (options.baseUrl || 'http://127.0.0.1:11435').replace(/\/+$/, '');
  const timeoutMs = options.timeoutMs ?? 30000;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const allowRemote = options.allowRemote === true;
  let lastHeaders = {};

  if (typeof fetchImpl !== 'function') {
    throw new ProxyError('No fetch implementation available');
  }

  let parsed;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new ProxyError(`Invalid proxy URL: ${baseUrl}`);
  }
  if (!allowRemote && !LOOPBACK_HOSTS.has(parsed.hostname)) {
    throw new ProxyError(`Refusing non-loopback proxy host: ${parsed.hostname}`);
  }

  async function requestWithMeta(path, { method = 'GET', body, headers } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchImpl(`${baseUrl}${path}`, {
        method,
        headers: {
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
          ...(headers || {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      });

      const capturedHeaders = {};
      if (response.headers && typeof response.headers.forEach === 'function') {
        response.headers.forEach((value, key) => {
          if (key.toLowerCase().startsWith('x-nexus-')) {
            capturedHeaders[key.toLowerCase()] = value;
          }
        });
      }
      lastHeaders = capturedHeaders;

      const text = await response.text();
      let payload = null;
      if (text) {
        try {
          payload = JSON.parse(text);
        } catch {
          payload = { raw: text };
        }
      }

      if (!response.ok) {
        const message =
          (payload && (payload.error || payload.message)) ||
          `nexus-proxy responded ${response.status}`;
        throw new ProxyError(String(message), { status: response.status, body: payload });
      }
      return { data: payload, headers: capturedHeaders };
    } catch (error) {
      if (error instanceof ProxyError) throw error;
      if (error && error.name === 'AbortError') {
        throw new ProxyError(`Timed out after ${timeoutMs}ms calling ${path}`);
      }
      throw new ProxyError(`Cannot reach nexus-proxy at ${baseUrl}: ${error.message}`);
    } finally {
      clearTimeout(timer);
    }
  }

  async function request(path, options) {
    const { data } = await requestWithMeta(path, options);
    return data;
  }

  const endpointSpec = {
    health: () => ['/health'],
    stateSummary: () => ['/nexus/state/summary'],
    stateDetails: () => ['/nexus/state/details'],
    statePrune: (payload = {}) => ['/nexus/state/prune', { method: 'POST', body: payload }],
    memoriesList: (payload = {}) => {
      const params = new URLSearchParams();
      if (payload?.session_id) params.set('session_id', String(payload.session_id));
      params.set('limit', String(payload?.limit ?? 50));
      return [`/nexus/memories?${params.toString()}`];
    },
    memoriesUpsert: (payload) => ['/nexus/memories', { method: 'POST', body: payload }],
    memoriesDelete: (payload) => ['/nexus/memories/delete', { method: 'POST', body: payload }],
    failuresList: (payload = {}) => {
      const qs = payload?.session_id ? `?session_id=${encodeURIComponent(String(payload.session_id))}` : '';
      return [`/nexus/failures${qs}`];
    },
    failuresClear: (payload = {}) => ['/nexus/failures/clear', { method: 'POST', body: payload }],
    toolsList: () => ['/nexus/tools'],
    toolsRoute: (payload = {}) => {
      const q = encodeURIComponent(String(payload?.q ?? ''));
      const topK = encodeURIComponent(String(payload?.top_k ?? 5));
      return [`/nexus/tools/route?q=${q}&top_k=${topK}`];
    },
    artifactsList: () => ['/nexus/artifacts'],
    airlockQuery: (payload) => ['/nexus/airlock/query', { method: 'POST', body: payload }],
    graphGet: (payload = {}) => {
      const sid = encodeURIComponent(String(payload?.session_id ?? 'default-session'));
      return [`/nexus/graph?session_id=${sid}`];
    },
    packerPreview: (payload) => ['/nexus/packer/preview', { method: 'POST', body: payload }],
    tags: () => ['/api/tags'],
    ps: () => ['/api/ps'],
    openaiModels: () => ['/v1/models'],
    airlockIngest: (payload) => ['/nexus/airlock/ingest', { method: 'POST', body: payload }],
    executeTool: (payload) => ['/nexus/tools/execute', { method: 'POST', body: payload }],
    executeWorkflow: (payload) => ['/nexus/workflows/execute', { method: 'POST', body: payload }],
    chat: (payload) => ['/api/chat', { method: 'POST', body: payload }],
    generate: (payload) => ['/api/generate', { method: 'POST', body: payload }],
    openaiChat: (payload) => ['/v1/chat/completions', { method: 'POST', body: payload }],
    embed: (payload) => ['/api/embed', { method: 'POST', body: payload }],
    configGet: () => ['/nexus/config'],
    configPost: (payload) => ['/nexus/config', { method: 'POST', body: payload }],
    configReset: (payload = {}) => ['/nexus/config/reset', { method: 'POST', body: payload }],
  };

  const api = {
    baseUrl,
    getLastHeaders: () => ({ ...lastHeaders }),
    request,
    requestWithMeta,
    async invokeWithHeaders(methodName, payload) {
      if (!Object.hasOwn(endpointSpec, methodName)) {
        throw new ProxyError(`Unknown proxy method: ${String(methodName)}`);
      }
      const [path, opts] = endpointSpec[methodName](payload);
      return requestWithMeta(path, opts);
    },
  };

  for (const [name, build] of Object.entries(endpointSpec)) {
    api[name] = (payload) => {
      const [path, opts] = build(payload);
      return request(path, opts);
    };
  }

  return api;
}

module.exports = { createProxyClient, ProxyError, LOOPBACK_HOSTS };
