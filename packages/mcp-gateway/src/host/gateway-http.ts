// =============================================================================
// File: packages/mcp-gateway/src/host/gateway-http.ts
// Purpose: Authenticated loopback HTTP API for the configured MCP host pool.
// Security: Static server/tool allow-lists, bearer auth, request size bounds,
//          bounded JSON parsing, sanitized errors, and loopback-only binding.
// Security references: CWE-306 (authentication), CWE-400 (resource limits).
// =============================================================================

import { GATEWAY_API_VERSION, GATEWAY_SERVICE, GATEWAY_VERSION } from '../version.js';
import { timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { decodeEmbeddingBlob } from '../compiler/tool-card-compiler.js';
import { ToolArgumentValidationError } from '../security/tool-argument-validator.js';
import { candidateSchemaPins } from '../security/schema-fingerprint.js';
import { ContainmentError, parseContainment } from './containment.js';
import { McpHostPool, McpServerUnavailableError, ServerConnectionOptions } from './mcp-host-pool.js';
import { ApprovalQueue, isApprovalId } from './approvals.js';

const MAX_REQUEST_BYTES = 256 * 1024;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const MAX_TOOL_REGISTRY_BYTES = 2 * 1024 * 1024;
const MAX_IN_FLIGHT_CALLS = 64;
const MAX_BODY_READ_MS = 10_000;
const TOOL_CALL_PATH = '/v1/tools/call';

export interface GatewayServerConfig {
  name: string;
  options: ServerConnectionOptions;
}

export interface GatewayHttpConfig {
  token: string;
  servers: GatewayServerConfig[];
  allowedTools: string[];
  toolPolicies: Record<string, 'readonly' | 'write' | 'destructive'>;
  /** Optional operator-approved v1 SHA-256 input-schema pins for all allowed tools. */
  schemaPins?: Record<string, string>;
  /** Allowed tools of any risk level that wait for the owner's approval (backend idea 11); empty when off. */
  approvalTools: string[];
  /** Secret of the owner's app for listing and deciding approvals; set exactly when approvalTools is not empty. */
  approverToken?: string;
  host: string;
  port: number;
}

/** Default TCP port of the gateway (11436 is nexus-runtime's, 11435 nexus-proxy's, 11434 Ollama's). */
export const DEFAULT_GATEWAY_PORT = 11437;

export function parseGatewayConfig(env: NodeJS.ProcessEnv = process.env): GatewayHttpConfig {
  const token = env.NEXUS_MCP_GATEWAY_TOKEN ?? '';
  if (Buffer.byteLength(token, 'utf8') < 32) {
    throw new Error('NEXUS_MCP_GATEWAY_TOKEN must contain at least 32 bytes');
  }

  const rawServers = env.NEXUS_MCP_SERVERS;
  if (!rawServers) throw new Error('NEXUS_MCP_SERVERS must define a non-empty static server list');
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawServers);
  } catch {
    throw new Error('NEXUS_MCP_SERVERS must be valid JSON');
  }
  if (!Array.isArray(parsed) || parsed.length < 1 || parsed.length > 32) {
    throw new Error('NEXUS_MCP_SERVERS must be an array containing 1 to 32 servers');
  }
  const names = new Set<string>();
  const servers: GatewayServerConfig[] = parsed.map((item: unknown) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) throw new Error('Invalid MCP server entry');
    const value = item as Record<string, unknown>;
    if (typeof value.name !== 'string' || !/^[a-zA-Z0-9_-]{1,64}$/.test(value.name)) {
      throw new Error('MCP server names must use letters, digits, underscore, or hyphen');
    }
    if (names.has(value.name.toLowerCase())) throw new Error(`Duplicate MCP server name '${value.name}'`);
    names.add(value.name.toLowerCase());
    if (!value.options || typeof value.options !== 'object' || Array.isArray(value.options)) {
      throw new Error(`MCP server '${value.name}' is missing connection options`);
    }
    const options = value.options as Record<string, unknown>;
    if (options.type === 'stdio') {
      if (typeof options.command !== 'string' || options.command.length < 1 || options.command.length > 2048) {
        throw new Error(`MCP stdio server '${value.name}' has an invalid command`);
      }
      if (options.args !== undefined && (!Array.isArray(options.args) || options.args.some((arg) => typeof arg !== 'string'))) {
        throw new Error(`MCP stdio server '${value.name}' args must be strings`);
      }
      if (options.env !== undefined && (!options.env || typeof options.env !== 'object' || Array.isArray(options.env) ||
          Object.values(options.env).some((entry) => typeof entry !== 'string'))) {
        throw new Error(`MCP stdio server '${value.name}' env must map strings to strings`);
      }
      if (options.contain !== undefined) parseContainment(value.name, options.contain);
      // SECURITY: an operator who wants every local tool contained gets a refusal, not a direct start (CWE-636).
      else if (env.NEXUS_MCP_REQUIRE_CONTAINMENT === 'true') {
        throw new ContainmentError(`MCP server '${value.name}': NEXUS_MCP_REQUIRE_CONTAINMENT is on and it has no contain settings`);
      }
      return { name: value.name, options: options as unknown as ServerConnectionOptions };
    }
    if (options.type === 'sse') {
      if (typeof options.url !== 'string' || options.url.length > 4096) {
        throw new Error(`MCP SSE server '${value.name}' has an invalid URL`);
      }
      let url: URL;
      try { url = new URL(options.url); } catch { throw new Error(`MCP SSE server '${value.name}' URL is invalid`); }
      const sseHost = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
      const sseLoopback = sseHost === 'localhost' || sseHost === '::1' || (isIP(sseHost) === 4 && sseHost.startsWith('127.'));
      if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
        throw new Error(`MCP SSE server '${value.name}' must use HTTP(S) without URL credentials`);
      }
      if (env.NEXUS_MCP_ALLOW_REMOTE_SSE !== 'true' && !sseLoopback) {
        throw new Error(`MCP SSE server '${value.name}' must target a loopback host unless NEXUS_MCP_ALLOW_REMOTE_SSE=true`);
      }
      return { name: value.name, options: options as unknown as ServerConnectionOptions };
    }
    throw new Error(`MCP server '${value.name}' type must be stdio or sse`);
  });

  const allowedTools = (env.NEXUS_MCP_ALLOWED_TOOLS ?? '')
    .split(',').map((tool) => tool.trim()).filter(Boolean);
  if (allowedTools.length === 0 || allowedTools.length > 512 ||
      new Set(allowedTools.map((tool) => tool.toLowerCase())).size !== allowedTools.length) {
    throw new Error('NEXUS_MCP_ALLOWED_TOOLS must explicitly list 1 to 512 unique server:tool names');
  }
  if (allowedTools.some((tool) => !/^[a-zA-Z0-9_-]{1,64}:[a-zA-Z0-9_.:-]{1,128}$/.test(tool))) {
    throw new Error('NEXUS_MCP_ALLOWED_TOOLS entries must use exact server:tool names');
  }
  const configuredServers = new Set(servers.map((server) => server.name));
  if (allowedTools.some((entry) => !configuredServers.has(entry.slice(0, entry.indexOf(':'))))) {
    throw new Error('NEXUS_MCP_ALLOWED_TOOLS references an unconfigured server');
  }
  let rawPolicies: unknown;
  try { rawPolicies = JSON.parse(env.NEXUS_MCP_TOOL_POLICIES ?? ''); }
  catch { throw new Error('NEXUS_MCP_TOOL_POLICIES must be a JSON object of trusted tool policies'); }
  if (!rawPolicies || typeof rawPolicies !== 'object' || Array.isArray(rawPolicies)) {
    throw new Error('NEXUS_MCP_TOOL_POLICIES must be a JSON object');
  }
  const toolPolicies: Record<string, 'readonly' | 'write' | 'destructive'> = {};
  for (const [toolId, policy] of Object.entries(rawPolicies)) {
    if (!allowedTools.includes(toolId) ||
        !['readonly', 'write', 'destructive'].includes(String(policy))) {
      throw new Error('NEXUS_MCP_TOOL_POLICIES contains an unallowed tool or invalid risk level');
    }
    toolPolicies[toolId] = policy as 'readonly' | 'write' | 'destructive';
  }
  if (Object.keys(toolPolicies).length !== allowedTools.length ||
      allowedTools.some((tool) => !Object.hasOwn(toolPolicies, tool))) {
    throw new Error('Every allowed MCP tool must have exactly one trusted side-effect policy');
  }

  let schemaPins: Record<string, string> | undefined;
  if (env.NEXUS_MCP_TOOL_SCHEMA_SHA256 !== undefined) {
    let parsedPins: unknown;
    try { parsedPins = JSON.parse(env.NEXUS_MCP_TOOL_SCHEMA_SHA256); }
    catch { throw new Error('NEXUS_MCP_TOOL_SCHEMA_SHA256 must be a JSON object'); }
    if (!parsedPins || typeof parsedPins !== 'object' || Array.isArray(parsedPins)) {
      throw new Error('NEXUS_MCP_TOOL_SCHEMA_SHA256 must be a JSON object');
    }
    const entries = Object.entries(parsedPins);
    if (entries.length !== allowedTools.length || entries.some(([id, hash]) =>
      !allowedTools.includes(id) || typeof hash !== 'string' || !/^[0-9a-f]{64}$/.test(hash))) {
      throw new Error('Schema pins must exactly cover the allowed tools with lowercase SHA-256 values');
    }
    schemaPins = Object.fromEntries(entries) as Record<string, string>;
  }

  // Backend idea 11: tools that wait for the owner's approval instead of running at once. Any allowed tool may be
  // listed, a read-only one too: a read can hand out private data, and holding a call never grants anything (it is
  // the stricter choice). Until 2026-12-22 a read-only entry stopped the Gateway, although NEXUS Desktop offers "Ask
  // me first" for every tool. SECURITY: an unknown or repeated name is still refused, so a typing mistake cannot
  // leave a tool without the hold its owner asked for (CWE-20, CWE-636, NIST AC-3, CM-6).
  const approvalTools = (env.NEXUS_MCP_APPROVAL_TOOLS ?? '').split(',').map((t) => t.trim()).filter(Boolean);
  let approverToken: string | undefined;
  if (approvalTools.length > 0) {
    if (new Set(approvalTools).size !== approvalTools.length || approvalTools.some((t) => !allowedTools.includes(t))) {
      throw new Error('NEXUS_MCP_APPROVAL_TOOLS must list allowed tools, each once');
    }
    approverToken = env.NEXUS_MCP_APPROVER_TOKEN ?? '';
    // SECURITY: a separate secret, so the caller holding the gateway token cannot approve its own calls (NIST AC-5).
    if (Buffer.byteLength(approverToken, 'utf8') < 32 || approverToken === token) {
      throw new Error('NEXUS_MCP_APPROVER_TOKEN must contain at least 32 bytes and differ from the gateway token');
    }
  } else if (env.NEXUS_MCP_APPROVER_TOKEN) {
    throw new Error('NEXUS_MCP_APPROVER_TOKEN is set but NEXUS_MCP_APPROVAL_TOOLS lists no tool');
  }

  const host = env.NEXUS_MCP_GATEWAY_HOST ?? '127.0.0.1';
  const cleanHost = host.toLowerCase().replace(/^\[|\]$/g, '');
  if (cleanHost !== 'localhost' && !(isIP(cleanHost) === 4 && cleanHost.startsWith('127.')) && cleanHost !== '::1') {
    throw new Error('MCP Gateway must bind to loopback; remote access is not supported');
  }
  // Default 11437 (backend idea 14): 11436 belongs to nexus-runtime, so the two never clash on one machine.
  const port = Number(env.NEXUS_MCP_GATEWAY_PORT ?? String(DEFAULT_GATEWAY_PORT));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('NEXUS_MCP_GATEWAY_PORT is invalid');
  return { token, servers, allowedTools, toolPolicies, schemaPins, approvalTools, approverToken, host, port };
}

/** Production startup must not advertise readiness with a partial or ambiguous registry. */
export function assertCompleteGatewayRegistry(pool: McpHostPool, allowedTools: string[]): void {
  const expected = new Set(allowedTools);
  const cards = pool.listTools();
  const discovered = new Set(cards.map((card) => card.id));
  if (!pool.isReady() || discovered.size !== cards.length || discovered.size !== expected.size ||
      [...expected].some((id) => !discovered.has(id))) {
    throw new Error('Configured MCP tool registry is incomplete or mismatched');
  }
}

/** Compare an operator-owned, complete pin set before production startup. */
export function assertApprovedGatewaySchemas(pool: McpHostPool, pins: Record<string, string>): void {
  const actual = candidateSchemaPins(pool.listTools());
  if (!pool.isReady() || Object.keys(actual).length !== Object.keys(pins).length ||
      Object.entries(actual).some(([id, hash]) => !Object.hasOwn(pins, id) || pins[id] !== hash)) {
    throw new Error('MCP input schema does not match operator-approved pins');
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown, maxBytes = MAX_RESPONSE_BYTES): void {
  let payload = Buffer.from(JSON.stringify(body));
  if (payload.length > maxBytes) {
    status = 502;
    payload = Buffer.from('{"error":"Response exceeds configured size limit"}');
  }
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': payload.length,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(payload);
}

function authorized(req: IncomingMessage, expected: string): boolean {
  const header = req.headers.authorization;
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) return false;
  const supplied = Buffer.from(header.slice(7), 'utf8');
  const target = Buffer.from(expected, 'utf8');
  return supplied.length === target.length && timingSafeEqual(supplied, target);
}

class BodyReadError extends Error {
  constructor(public readonly kind: 'too_large' | 'timeout' | 'disconnected') { super(kind); }
}

/** Absolute body deadline, not an inactivity timeout: trickling cannot extend it. */
function readJson(req: IncomingMessage, timeoutMs: number): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const cleanup = (): void => {
      clearTimeout(timer);
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('aborted', onAborted);
      req.removeListener('error', onError);
      req.removeListener('close', cleanup);
    };
    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      req.pause();
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('aborted', onAborted);
      // Keep the error listener until close: an aborted IncomingMessage may
      // emit an error after its 'aborted' event.
      req.once('close', cleanup);
      reject(error);
    };
    const onData = (chunk: Buffer | string): void => {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += bytes.length;
      if (total > MAX_REQUEST_BYTES) return fail(new BodyReadError('too_large'));
      chunks.push(bytes);
    };
    const onEnd = (): void => {
      if (settled) return;
      settled = true;
      cleanup();
      let value: unknown;
      try { value = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
      catch { reject(new Error('Invalid JSON body')); return; }
      if (!value || typeof value !== 'object' || Array.isArray(value)) {
        reject(new Error('Body must be a JSON object'));
        return;
      }
      resolve(value as Record<string, unknown>);
    };
    const onAborted = (): void => fail(new BodyReadError('disconnected'));
    const onError = (): void => fail(new BodyReadError('disconnected'));
    const timer = setTimeout(() => fail(new BodyReadError('timeout')), timeoutMs);
    req.on('data', onData);
    req.once('end', onEnd);
    req.once('aborted', onAborted);
    req.on('error', onError);
    if (req.destroyed) fail(new BodyReadError('disconnected'));
  });
}

export function createGatewayHttpHandler(
  pool: McpHostPool,
  token: string,
  toolPolicies: Record<string, 'readonly' | 'write' | 'destructive'>,
  limits: { maxConcurrentCalls?: number; bodyReadTimeoutMs?: number } = {},
  approvals?: { queue: ApprovalQueue; approverToken: string; tools: string[] },
) {
  if (approvals && (Buffer.byteLength(approvals.approverToken, 'utf8') < 32 || approvals.approverToken === token)) {
    throw new Error('Invalid approver token');
  }
  const needsApproval = (server: string, tool: string) =>
    approvals?.tools.some((id) => id.toLowerCase() === `${server}:${tool}`.toLowerCase()) ?? false;
  // Optional lower bounds permit embedded hosts and tests to tighten limits;
  // callers cannot relax the standalone service's ceilings.
  const maxConcurrentCalls = limits.maxConcurrentCalls ?? MAX_IN_FLIGHT_CALLS;
  const bodyReadTimeoutMs = limits.bodyReadTimeoutMs ?? MAX_BODY_READ_MS;
  if (!Number.isInteger(maxConcurrentCalls) || maxConcurrentCalls < 1 || maxConcurrentCalls > MAX_IN_FLIGHT_CALLS ||
      !Number.isInteger(bodyReadTimeoutMs) || bodyReadTimeoutMs < 1 || bodyReadTimeoutMs > MAX_BODY_READ_MS) {
    throw new Error('Invalid Gateway request limits');
  }
  const policyFor = (server: string, tool: string) =>
    Object.entries(toolPolicies).find(([id]) => id.toLowerCase() === `${server}:${tool}`.toLowerCase())?.[1];
  let inFlightCalls = 0;
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const pathname = (req.url ?? '/').split('?')[0] ?? '/';
    if (pathname === '/health') {
      if (req.method !== 'GET') {
        res.setHeader('allow', 'GET');
        res.setHeader('connection', 'close');
        sendJson(res, 405, { error: 'Method not allowed' });
        return;
      }
      // Version and API level only (backend idea 12): no paths, servers or tool names before authentication (CWE-200).
      sendJson(res, 200, { status: 'ok', service: GATEWAY_SERVICE, version: GATEWAY_VERSION, api_version: GATEWAY_API_VERSION });
      return;
    }
    if (pathname === '/ready') {
      if (req.method !== 'GET') {
        res.setHeader('allow', 'GET');
        res.setHeader('connection', 'close');
        sendJson(res, 405, { error: 'Method not allowed' });
        return;
      }
      const ready = pool.isReady();
      sendJson(res, ready ? 200 : 503, { status: ready ? 'ready' : 'not_ready', service: 'nexus-mcp-gateway' });
      return;
    }
    if (pathname === '/v1/status') {
      if (req.method !== 'GET') {
        res.setHeader('allow', 'GET');
        res.setHeader('connection', 'close');
        sendJson(res, 405, { error: 'Method not allowed' });
        return;
      }
      if (!authorized(req, token)) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      sendJson(res, 200, { ready: pool.isReady(), servers: pool.serverStatuses() });
      return;
    }
    if (pathname === '/v1/tools') {
      if (req.method !== 'GET') {
        res.setHeader('allow', 'GET');
        res.setHeader('connection', 'close');
        sendJson(res, 405, { error: 'Method not allowed' });
        return;
      }
      if (!authorized(req, token)) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      if (!pool.isReady()) {
        sendJson(res, 503, { error: 'MCP Gateway registry is not ready' });
        return;
      }
      const cards = pool.listTools().flatMap((card) => {
        const side_effect_level = policyFor(card.server_name, card.tool_name);
        return side_effect_level ? [{
          ...card,
          side_effect_level,
          runs_in: pool.runsIn(card.server_name),
          embedding: card.embedding ? Array.from(decodeEmbeddingBlob(card.embedding)) : [],
        }] : [];
      });
      sendJson(res, 200, { tools: cards }, MAX_TOOL_REGISTRY_BYTES);
      return;
    }
    if (pathname === '/v1/approvals' || pathname === '/v1/approvals/decide') {
      // Backend idea 11: only the owner's app, with the approver token, lists and decides approvals.
      if (!approvals) {
        sendJson(res, 404, { error: 'Not found' });
        return;
      }
      const wanted = pathname === '/v1/approvals' ? 'GET' : 'POST';
      if (req.method !== wanted) {
        res.setHeader('allow', wanted);
        res.setHeader('connection', 'close');
        sendJson(res, 405, { error: 'Method not allowed' });
        return;
      }
      // SECURITY: the gateway token is refused here on purpose (separation of duties, NIST AC-5).
      if (!authorized(req, approvals.approverToken)) {
        res.setHeader('connection', 'close');
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      if (wanted === 'GET') {
        sendJson(res, 200, { approvals: approvals.queue.pending() });
        return;
      }
      try {
        const body = await readJson(req, bodyReadTimeoutMs);
        const { id, decision } = body;
        if (!isApprovalId(id) || (decision !== 'approve' && decision !== 'decline')) {
          sendJson(res, 400, { error: 'Expected id and decision (approve or decline)' });
          return;
        }
        const ok = approvals.queue.decide(id, decision);
        sendJson(res, ok ? 200 : 404, ok ? { id, decision } : { error: 'No pending approval with this id' });
      } catch {
        res.setHeader('connection', 'close');
        sendJson(res, 400, { error: 'Invalid request body' });
      }
      return;
    }
    if (pathname !== TOOL_CALL_PATH) {
      sendJson(res, 404, { error: 'Not found' });
      return;
    }
    if (req.method !== 'POST') {
      res.setHeader('allow', 'POST');
      res.setHeader('connection', 'close');
      sendJson(res, 405, { error: 'Method not allowed' });
      return;
    }
    if (!authorized(req, token)) {
      res.setHeader('connection', 'close');
      sendJson(res, 401, { error: 'Unauthorized' });
      return;
    }
    if (!req.headers['content-type']?.toLowerCase().startsWith('application/json')) {
      res.setHeader('connection', 'close');
      sendJson(res, 415, { error: 'Content-Type must be application/json' });
      return;
    }
    // Admit before reading: otherwise arbitrarily many authenticated partial
    // uploads can accumulate outside the existing upstream concurrency limit.
    if (inFlightCalls >= maxConcurrentCalls) {
      res.setHeader('connection', 'close');
      sendJson(res, 503, { error: 'Gateway is at its concurrent call limit' });
      return;
    }
    inFlightCalls += 1;
    try {
      const body = await readJson(req, bodyReadTimeoutMs);
      if (res.destroyed) return;
      const { server, tool, arguments: toolArgs } = body;
      if (typeof server !== 'string' || typeof tool !== 'string' ||
          !toolArgs || typeof toolArgs !== 'object' || Array.isArray(toolArgs)) {
        sendJson(res, 400, { error: 'Expected server, tool, and object arguments' });
        return;
      }
      if (needsApproval(server, tool)) {
        const approvalId = (body as Record<string, unknown>).approval_id;
        if (approvalId === undefined) {
          const held = approvals!.queue.request(server, tool, toolArgs as Record<string, unknown>);
          if (!held) {
            sendJson(res, 503, { error: 'Too many approvals are waiting' });
            return;
          }
          // Not run: the owner decides first. The caller sends the same call again with approval_id.
          sendJson(res, 202, { approval: { id: held.id, status: 'pending', expires_at: held.expires_at } });
          return;
        }
        // SECURITY: runs only an approved, unexpired, unused grant for exactly these arguments (CWE-345, CWE-294).
        if (!isApprovalId(approvalId) ||
            !approvals!.queue.consume(approvalId, server, tool, toolArgs as Record<string, unknown>)) {
          sendJson(res, 403, { error: 'The call is not approved, or the approval does not match this call' });
          return;
        }
      }
      const controller = new AbortController();
      res.once('close', () => {
        if (!res.writableEnded) controller.abort();
      });
      const result = await pool.callTool(server, tool, toolArgs as Record<string, unknown>, {
        signal: controller.signal,
        timeoutMs: 25_000,
      });
      if (!res.destroyed) sendJson(res, 200, { result });
    } catch (error) {
      if (res.destroyed) return;
      const message = error instanceof Error ? error.message : 'MCP tool call failed';
      const isClientError = ['Invalid JSON body', 'Body must be a JSON object'].includes(message);
      const isArgumentError = error instanceof ToolArgumentValidationError;
      const isUnavailable = error instanceof McpServerUnavailableError;
      const bodyError = error instanceof BodyReadError;
      // On incomplete uploads, close instead of draining an untrusted body or
      // interpreting its remaining bytes as another keep-alive request.
      if (bodyError) res.setHeader('connection', 'close');
      const status = bodyError && error.kind === 'timeout' ? 408 :
        bodyError && error.kind === 'too_large' ? 413 : isClientError ? 400 :
        isArgumentError ? 422 : isUnavailable ? 503 : 502;
      sendJson(res, status, {
        error: status === 408 ? 'Request body timed out' : status === 413 ? 'Request too large' :
          isClientError ? 'Invalid request body' :
          isArgumentError ? 'Tool arguments do not satisfy the input schema' :
          isUnavailable ? 'MCP server is not available' : 'MCP tool execution failed',
      });
    } finally {
      inFlightCalls -= 1;
    }
  };
}
