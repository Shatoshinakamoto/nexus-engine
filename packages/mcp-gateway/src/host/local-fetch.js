// =============================================================================
// File: packages/mcp-gateway/src/host/local-fetch.js
// Purpose: The one `fetch` for servers on this computer in the Node code (MCP servers over SSE, the proxy health check,
//          the media tools' runtime): the JavaScript twin of crates/nexus-tls/src/local.rs. Plain JavaScript with JSDoc
//          types, so that scripts/media-mcp-server.mjs can use this same file without a build step.
//          Node's own `fetch` follows redirects and, with NODE_USE_ENV_PROXY=1, sends loopback requests to the proxy.
// Inputs / trust boundaries: addresses from settings (checked for every request); answers from whatever listens on the
//          local port (untrusted: it may offer a redirect).
// Outputs: `localFetch` (this computer only), `routedFetch` (protected for this computer, Node's fetch for the rest),
//          `isLocalUrl`.
// Security controls: CWE-918 / CWE-20 (address checked for every request), CWE-200 / NIST SC-7(8) (own agent, which never
//          reads proxy settings), CWE-601 (no redirects: a 3xx is the answer, or an error with `redirect: 'error'`),
//          CWE-350 (`localhost` is pinned; the hosts file and DNS are not asked).
// Dependencies: node:http, node:https and node:stream only.
// See docs/features/local-only-http.md.
// =============================================================================

import http from 'node:http';
import https from 'node:https';
import { Readable } from 'node:stream';

// SECURITY: own agents. A plain Agent has no proxy support; only Node's global one reads HTTP_PROXY (CWE-200).
const httpAgent = new http.Agent({ keepAlive: false });
const httpsAgent = new https.Agent({ keepAlive: false });

/**
 * Tells whether an address is http(s) on this computer: localhost, 127.0.0.0/8 or ::1.
 *
 * Security: works on the parsed host, so `http://127.0.0.1@evil.example` and `http://localhost.evil.example` are not local.
 * @param {string | URL} url the address.
 * @returns {boolean} true only for this computer; false for anything that is not a URL.
 */
export function isLocalUrl(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
  // The URL parser has already turned forms such as 2130706433 or 0x7f.1 into 127.0.0.1.
  return u.hostname === 'localhost' || u.hostname === '[::1]' || /^127(\.\d{1,3}){3}$/.test(u.hostname);
}

/**
 * Name lookup that only ever gives this computer. SECURITY: the hosts file and DNS are never asked (CWE-350).
 * @param {string} _host ignored: `localFetch` has already checked it.
 * @param {import('node:dns').LookupOptions} options `all` is set when Node wants every address.
 * @param {(err: Error | null, address: any, family?: number) => void} done receives the addresses.
 */
function loopbackLookup(_host, options, done) {
  if (options.all) done(null, [{ address: '127.0.0.1', family: 4 }, { address: '::1', family: 6 }]);
  else done(null, '127.0.0.1', 4);
}

/**
 * `fetch` for a server on this computer. The body may stream (SSE).
 *
 * Security: see the file header. Refuses other hosts and addresses with a user name or password.
 * @param {string | URL} url an address on this computer.
 * @param {RequestInit} [init] method, headers, signal, `redirect: 'error'`, and a text or byte body.
 * @returns {Promise<Response>} the answer; a 3xx is returned as it is, never followed.
 * @throws {Error} for another host, an unsupported body, a failed connection, or a 3xx with `redirect: 'error'`.
 */
export async function localFetch(url, init = {}) {
  const target = new URL(url);
  if (!isLocalUrl(target) || target.username || target.password) {
    throw new Error('Security policy (CWE-918): the address must be on this computer');
  }
  const { body } = init;
  if (body != null && typeof body !== 'string' && !(body instanceof Uint8Array)) {
    throw new TypeError('localFetch sends text or bytes only');
  }
  const headers = new Headers(init.headers);
  // This function does not unpack compressed answers, so none are asked for.
  headers.set('accept-encoding', 'identity');
  if (body != null) headers.set('content-length', String(Buffer.byteLength(body)));
  const secure = target.protocol === 'https:';
  return await new Promise((resolve, reject) => {
    const request = (secure ? https : http).request(target, {
      method: init.method ?? 'GET',
      headers: Object.fromEntries(headers),
      agent: secure ? httpsAgent : httpAgent,
      lookup: loopbackLookup,
      ...(init.signal ? { signal: init.signal } : {}),
    }, (answer) => {
      const status = answer.statusCode ?? 0;
      // SECURITY: never follow; the caller sees the 3xx or gets an error (CWE-601).
      if (status >= 300 && status < 400 && init.redirect === 'error') {
        answer.destroy();
        reject(new TypeError('the local server answered with a redirect'));
        return;
      }
      const out = new Headers();
      for (let i = 0; i < answer.rawHeaders.length; i += 2) out.append(answer.rawHeaders[i], answer.rawHeaders[i + 1]);
      const empty = [204, 205, 304].includes(status) || init.method === 'HEAD';
      if (empty) answer.resume();
      try {
        resolve(new Response(empty ? null : /** @type {any} */ (Readable.toWeb(answer)), { status, headers: out }));
      } catch (error) {
        // For example a status outside 200..599 from a broken server.
        answer.destroy();
        reject(error);
      }
    });
    request.on('error', reject);
    request.end(body ?? undefined);
  });
}

/**
 * `fetch` for an address that may be local or remote: this computer gets {@link localFetch}; everything else gets Node's
 * own fetch with the same settings, including the person's proxy.
 * @param {string | URL} url the address.
 * @param {RequestInit} [init] as for `fetch`.
 * @returns {Promise<Response>} the answer.
 */
export function routedFetch(url, init) {
  return isLocalUrl(url) ? localFetch(url, init) : fetch(url, init);
}
