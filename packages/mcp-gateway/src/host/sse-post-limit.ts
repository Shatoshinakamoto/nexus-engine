// Bound pending SSE message POSTs awaiting HTTP response headers. The MCP SDK's
// JSON-RPC request timeout does not abort its original transport POST.
// These limits do not prove that the upstream stopped processing a request.
// @security NIST SP 800-53 SC-5 / SI-10, OWASP ASVS L2 V5.1, CWE-400 / CWE-770.

import { routedFetch } from './local-fetch.js';

export const MAX_PENDING_SSE_POSTS = 64;
export const MAX_SSE_POST_HEADER_TIMEOUT_MS = 25_000;

export interface SsePostLimits {
  maxPending: number;
  headerTimeoutMs: number;
}

export function validateSsePostLimits(limits: SsePostLimits): void {
  if (!Number.isInteger(limits.maxPending) || limits.maxPending < 1 || limits.maxPending > MAX_PENDING_SSE_POSTS ||
      !Number.isInteger(limits.headerTimeoutMs) || limits.headerTimeoutMs < 1 || limits.headerTimeoutMs > MAX_SSE_POST_HEADER_TIMEOUT_MS) {
    throw new Error('Invalid SSE POST limits');
  }
}

/** One instance per SSE transport; lower settings can tighten, not relax, ceilings. */
export function createBoundedSsePostFetch(limits: SsePostLimits): typeof fetch {
  validateSsePostLimits(limits);
  const { maxPending, headerTimeoutMs } = limits;
  let pending = 0;
  return async (url, init) => {
    if (pending >= maxPending) throw new Error('MCP SSE POST capacity exceeded');
    pending += 1;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), headerTimeoutMs);
    try {
      const callerSignal = init?.signal ?? (url instanceof Request ? url.signal : undefined);
      const signal = callerSignal ? AbortSignal.any([callerSignal, controller.signal]) : controller.signal;
      // The SDK applies its own same-origin redirect handling around this fetch.
      // SECURITY: a server on this computer is never asked through a proxy, and its redirects are not followed here
      // (local-fetch.js; CWE-200, CWE-601). Remote servers, only with allowRemoteSse, keep Node's fetch.
      const response = await routedFetch(url instanceof Request ? url.url : url, { ...init, signal });
      // Otherwise the SDK buffers the entire non-2xx body with response.text().
      if (!response.ok && response.body) void response.body.cancel().catch(() => {});
      return response;
    } finally {
      clearTimeout(timer);
      pending -= 1;
    }
  };
}
