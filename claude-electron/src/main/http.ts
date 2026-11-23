/**
 * File: claude-electron/src/main/http.ts
 * Purpose: The shell's HTTP client for the local NEXUS services (proxy, runtime, gateway, Ollama). Every request
 *          goes to 127.0.0.1 on a port from the validated config, with a timeout and a cap on the reply size.
 *          Also maps transport failures and service error replies onto the bridge's error codes.
 * Inputs: method, path and JSON body built by the shell's endpoint table (claude-ui shared/endpoints.ts); replies
 *         from local services (trusted programs, but replies are still bounded and parsed defensively).
 * Outputs: `{ status, headers, text }` or a BridgeError; for streams, the live response.
 * Security:
 *  - The host is fixed to 127.0.0.1 and never taken from the renderer or a reply (CWE-918 SSRF, NIST SC-7).
 *  - Paths must start with "/" and contain no spaces, control characters or "#", so nothing can be smuggled into
 *    the request line (CWE-113, CWE-74).
 *  - Redirects are not followed (node:http never does), so a service cannot bounce a request elsewhere (CWE-601).
 *  - Request bodies are checked for size and nesting depth before sending; replies are cut off at a cap and
 *    abort on timeout (CWE-400, CWE-674).
 *  - No proxy environment variables are read: loopback traffic must never leave the machine (CWE-668).
 * Dependencies: node:http.
 */

import http from "node:http";
import { BridgeError, cleanText, fail } from "./errors.ts";
import { CALL_TIMEOUT_MS, MAX_BODY_BYTES, MAX_BODY_DEPTH, MAX_REPLY_BYTES } from "./limits.ts";

export const LOOPBACK = "127.0.0.1";

export interface HttpRequest {
  port: number;
  method: "GET" | "POST" | "DELETE";
  path: string;
  /** Serialised as JSON when present. */
  body?: unknown;
  timeoutMs?: number;
  maxBytes?: number;
  /**
   * Cap on the encoded request body; MAX_BODY_BYTES (256 KiB) when absent. Only the shell sets a larger one: chat
   * requests, which are validated against MAX_CHAT_REQUEST_BYTES (2 MiB) before they get here.
   */
  bodyMaxBytes?: number;
  /** Extra request headers set by the shell (never by the renderer), e.g. the gateway token. */
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

export interface HttpReply {
  status: number;
  headers: [string, string][];
  contentType: string;
  text: string;
}

const PATH_OK = /^\/[^\s#\u0000-\u001f\u007f]*$/;

/** Depth of nested arrays/objects in a JSON value (iterative, so a deep value cannot overflow the stack). */
export function jsonDepth(value: unknown, limit = MAX_BODY_DEPTH + 1): number {
  let max = 0;
  const stack: [unknown, number][] = [[value, 0]];
  while (stack.length) {
    const [v, d] = stack.pop()!;
    if (v === null || typeof v !== "object") continue;
    const depth = d + 1;
    if (depth > max) max = depth;
    if (max >= limit) return max;
    for (const child of Array.isArray(v) ? v : Object.values(v as Record<string, unknown>)) stack.push([child, depth]);
  }
  return max;
}

/**
 * Serialises a request body after checking depth and size.
 * @throws BridgeError E_TOO_LARGE or E_BAD_REQUEST.
 */
export function encodeBody(body: unknown, maxBytes = MAX_BODY_BYTES): string {
  if (jsonDepth(body) > MAX_BODY_DEPTH) fail("E_TOO_LARGE", `The request nests deeper than ${MAX_BODY_DEPTH} levels.`);
  let text: string;
  try {
    text = JSON.stringify(body ?? null);
  } catch {
    fail("E_BAD_REQUEST", "The request could not be encoded as JSON.");
  }
  if (Buffer.byteLength(text) > maxBytes) fail("E_TOO_LARGE", `The request is larger than ${Math.round(maxBytes / 1024)} KiB.`);
  return text;
}

function checkTarget(port: number, path: string): void {
  if (!Number.isInteger(port) || port < 1 || port > 65535) fail("E_INTERNAL", "Invalid service port.");
  if (!PATH_OK.test(path) || path.length > 4096) fail("E_BAD_REQUEST", "Invalid request path.");
}

/**
 * Opens a request and resolves with the response object (status line and headers received).
 * `timeoutMs` is an idle timeout on the socket: it also ends a reply that stops sending after its headers, and
 * `timedOut()` tells the reader that this is why the reply broke off.
 */
export function openRequest(req: HttpRequest): Promise<{ res: http.IncomingMessage; abort: () => void; timedOut: () => boolean }> {
  checkTarget(req.port, req.path);
  // SECURITY: the body is re-checked here with the caller's cap (256 KiB unless the shell chose another), so no
  // path can send an unchecked body (CWE-400).
  const payload = req.body === undefined ? undefined : encodeBody(req.body, req.bodyMaxBytes ?? MAX_BODY_BYTES);
  return new Promise((resolve, reject) => {
    let timedOut = false;
    const r = http.request(
      {
        host: LOOPBACK,
        port: req.port,
        method: req.method,
        path: req.path,
        // SECURITY: no agent pooling across services, explicit headers only (no cookies, no auth from elsewhere).
        agent: false,
        headers: {
          accept: "application/json, application/x-ndjson, text/plain",
          ...(payload !== undefined ? { "content-type": "application/json", "content-length": Buffer.byteLength(payload) } : {}),
          ...req.headers,
        },
        signal: req.signal,
      },
      (res) => resolve({ res, abort: () => r.destroy(), timedOut: () => timedOut }),
    );
    r.setTimeout(req.timeoutMs ?? CALL_TIMEOUT_MS, () => {
      timedOut = true;
      r.destroy(new BridgeError("E_TIMEOUT", "The service did not answer in time."));
    });
    r.on("error", (error) => reject(mapTransportError(error, req.port)));
    if (payload !== undefined) r.write(payload);
    r.end();
  });
}

/** Maps socket errors onto bridge codes with plain-English text. */
export function mapTransportError(error: unknown, port: number): BridgeError {
  if (error instanceof BridgeError) return error;
  const code = (error as NodeJS.ErrnoException)?.code;
  if (code === "ECONNREFUSED" || code === "ECONNRESET" || code === "EHOSTUNREACH") {
    return new BridgeError("E_UNAVAILABLE", `Nothing answers at http://${LOOPBACK}:${port}. Start the service first.`);
  }
  if (code === "ETIMEDOUT" || (error as Error)?.name === "TimeoutError") return new BridgeError("E_TIMEOUT", "The service did not answer in time.");
  if ((error as Error)?.name === "AbortError" || code === "ABORT_ERR") return new BridgeError("E_TIMEOUT", "The request was cancelled.");
  return new BridgeError("E_UPSTREAM", "The connection to the service failed.");
}

/** Sends a request and reads the whole reply (bounded). */
export async function request(req: HttpRequest): Promise<HttpReply> {
  const { res, abort, timedOut } = await openRequest(req);
  const max = req.maxBytes ?? MAX_REPLY_BYTES;
  const timeoutMs = req.timeoutMs ?? CALL_TIMEOUT_MS;
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    const timer = setTimeout(() => {
      abort();
      reject(new BridgeError("E_TIMEOUT", "The service did not finish its answer in time."));
    }, timeoutMs);
    res.on("data", (chunk: Buffer) => {
      size += chunk.length;
      // SECURITY: stop reading once the cap is passed instead of buffering an unbounded reply (CWE-400).
      if (size > max) {
        clearTimeout(timer);
        abort();
        reject(new BridgeError("E_TOO_LARGE", `The service's answer is larger than ${Math.round(max / (1024 * 1024))} MiB.`));
        return;
      }
      chunks.push(chunk);
    });
    res.on("error", () => {
      clearTimeout(timer);
      // The service answered and then the reply broke off: a stalled socket is a timeout, anything else a lost
      // connection (never "nothing answers", which would send the person looking for a stopped service).
      reject(timedOut() ? new BridgeError("E_TIMEOUT", "The service did not finish its answer in time.") : new BridgeError("E_UPSTREAM", "The connection to the service broke off during its answer."));
    });
    res.on("end", () => {
      clearTimeout(timer);
      const headers: [string, string][] = [];
      for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) headers.push([res.rawHeaders[i], res.rawHeaders[i + 1]]);
      resolve({ status: res.statusCode ?? 0, headers, contentType: String(res.headers["content-type"] ?? ""), text: Buffer.concat(chunks).toString("utf8") });
    });
  });
}

/**
 * Turns a non-2xx reply into a BridgeError with a short message (plan section 4.6).
 *  - 422 (the runtime's JSON extractor, text/plain) and other 4xx with a validation message → E_BAD_REQUEST when
 *    the service rejected the input shape, E_UPSTREAM for the services' own security errors (400 JSON).
 *  - 404 → E_UNAVAILABLE (the running version does not have that route), 5xx → E_UPSTREAM.
 */
export function replyError(reply: HttpReply): BridgeError {
  let message = "";
  if (/json/i.test(reply.contentType)) {
    try {
      const v = JSON.parse(reply.text) as { error?: unknown; message?: unknown; detail?: unknown };
      const err = v?.error;
      message =
        typeof err === "string" ? err
        : err && typeof err === "object" && typeof (err as { message?: unknown }).message === "string" ? (err as { message: string }).message
        : typeof v?.message === "string" ? v.message
        : typeof v?.detail === "string" ? v.detail
        : "";
    } catch {
      message = "";
    }
  } else {
    message = reply.text;
  }
  const text = cleanText(message) || `The service answered with status ${reply.status}.`;
  if (reply.status === 422) return new BridgeError("E_BAD_REQUEST", text, reply.status);
  if (reply.status === 404) return new BridgeError("E_UNAVAILABLE", `${text} (this version of the service may not have that feature)`, reply.status);
  if (reply.status === 413) return new BridgeError("E_TOO_LARGE", text, reply.status);
  if (reply.status === 408 || reply.status === 504) return new BridgeError("E_TIMEOUT", text, reply.status);
  return new BridgeError("E_UPSTREAM", text, reply.status);
}

/** Parses a 2xx JSON reply; an empty body becomes null and non-JSON text is returned as a string. */
export function replyData(reply: HttpReply): unknown {
  if (reply.text.length === 0) return null;
  if (/json/i.test(reply.contentType) || /^[\s]*[[{]/.test(reply.text)) {
    try {
      return JSON.parse(reply.text);
    } catch {
      fail("E_UPSTREAM", "The service sent an answer that is not valid JSON.");
    }
  }
  return reply.text;
}

/** True when something answers 2xx on `GET /health` of the port within `timeoutMs`. */
export async function probeHealth(port: number, path = "/health", timeoutMs = 2000): Promise<{ ok: boolean; body: unknown }> {
  try {
    const reply = await request({ port, method: "GET", path, timeoutMs, maxBytes: 64 * 1024 });
    if (reply.status < 200 || reply.status >= 300) return { ok: false, body: null };
    let body: unknown = null;
    try {
      body = JSON.parse(reply.text);
    } catch {
      body = reply.text.slice(0, 200);
    }
    return { ok: true, body };
  } catch {
    return { ok: false, body: null };
  }
}
