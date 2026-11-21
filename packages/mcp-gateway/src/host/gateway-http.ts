// =============================================================================
// File: packages/mcp-gateway/src/host/gateway-http.ts
// Purpose: Authenticated loopback HTTP API for the configured MCP host pool.
// Security: Static server/tool allow-lists, bearer auth, request size bounds,
//          bounded JSON parsing, sanitized errors, and loopback-only binding.
// Security references: CWE-306 (authentication), CWE-400 (resource limits).
// =============================================================================

import { timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { decodeEmbeddingBlob } from '../compiler/tool-card-compiler.js';
import { ToolArgumentValidationError } from '../security/tool-argument-validator.js';
import { McpHostPool, McpServerUnavailableError, ServerConnectionOptions } from './mcp-host-pool.js';

const MAX_REQUEST_BYTES = 256 * 1024;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const MAX_TOOL_REGISTRY_BYTES = 2 * 1024 * 1024;
const MAX_IN_FLIGHT_CALLS = 64;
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
  host: string;
  port: number;
}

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
      return { name: value.name, options: options as unknown as ServerConnectionOptions };
    }
    if (options.type === 'sse') {
      if (typeof options.url !== 'string' || options.url.length > 4096) {
        throw new Error(`MCP SSE server '${value.name}' has an invalid URL`);
      }
      let url: URL;
      try { url = new URL(options.url); } catch { throw new Error(`MCP SSE server '${value.name}' URL is invalid`); }
      if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
        throw new Error(`MCP SSE server '${value.name}' must use HTTP(S) without URL credentials`);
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

  const host = env.NEXUS_MCP_GATEWAY_HOST ?? '127.0.0.1';
  if (host !== 'localhost' && !(isIP(host) === 4 && host.startsWith('127.')) && host !== '::1') {
    throw new Error('MCP Gateway must bind to loopback; remote access is not supported');
  }
  const port = Number(env.NEXUS_MCP_GATEWAY_PORT ?? '11436');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('NEXUS_MCP_GATEWAY_PORT is invalid');
  return { token, servers, allowedTools, toolPolicies, host, port };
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

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += bytes.length;
    if (total > MAX_REQUEST_BYTES) throw new Error('Request too large');
    chunks.push(bytes);
  }
  let value: unknown;
  try { value = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw new Error('Invalid JSON body'); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Body must be a JSON object');
  return value as Record<string, unknown>;
}

export function createGatewayHttpHandler(
  pool: McpHostPool,
  token: string,
  toolPolicies: Record<string, 'readonly' | 'write' | 'destructive'>,
) {
  const policyFor = (server: string, tool: string) =>
    Object.entries(toolPolicies).find(([id]) => id.toLowerCase() === `${server}:${tool}`.toLowerCase())?.[1];
  let inFlightCalls = 0;
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (req.method === 'GET' && req.url === '/health') {
      sendJson(res, 200, { status: 'ok', service: 'nexus-mcp-gateway' });
      return;
    }
    if (req.method === 'GET' && req.url === '/ready') {
      const ready = pool.isReady();
      sendJson(res, ready ? 200 : 503, { status: ready ? 'ready' : 'not_ready', service: 'nexus-mcp-gateway' });
      return;
    }
    if (req.method === 'GET' && req.url === '/v1/status') {
      if (!authorized(req, token)) {
        sendJson(res, 401, { error: 'Unauthorized' });
        return;
      }
      sendJson(res, 200, { ready: pool.isReady(), servers: pool.serverStatuses() });
      return;
    }
    if (req.method === 'GET' && req.url === '/v1/tools') {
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
          embedding: Array.from(decodeEmbeddingBlob(card.embedding)),
        }] : [];
      });
      sendJson(res, 200, { tools: cards }, MAX_TOOL_REGISTRY_BYTES);
      return;
    }
    if (req.url !== TOOL_CALL_PATH) {
      sendJson(res, 404, { error: 'Not found' });
      return;
    }
    if (req.method !== 'POST') {
      res.setHeader('allow', 'POST');
      sendJson(res, 405, { error: 'Method not allowed' });
      return;
    }
    if (!authorized(req, token)) {
      sendJson(res, 401, { error: 'Unauthorized' });
      return;
    }
    if (!req.headers['content-type']?.toLowerCase().startsWith('application/json')) {
      sendJson(res, 415, { error: 'Content-Type must be application/json' });
      return;
    }
    try {
      const body = await readJson(req);
      const { server, tool, arguments: toolArgs } = body;
      if (typeof server !== 'string' || typeof tool !== 'string' ||
          !toolArgs || typeof toolArgs !== 'object' || Array.isArray(toolArgs)) {
        sendJson(res, 400, { error: 'Expected server, tool, and object arguments' });
        return;
      }
      if (inFlightCalls >= MAX_IN_FLIGHT_CALLS) {
        sendJson(res, 503, { error: 'Gateway is at its concurrent call limit' });
        return;
      }
      inFlightCalls += 1;
      try {
        const controller = new AbortController();
        res.once('close', () => {
          if (!res.writableEnded) controller.abort();
        });
        const result = await pool.callTool(server, tool, toolArgs as Record<string, unknown>, {
          signal: controller.signal,
          timeoutMs: 25_000,
        });
        sendJson(res, 200, { result });
      } finally {
        inFlightCalls -= 1;
      }
    } catch (error) {
      if (res.destroyed) return;
      const message = error instanceof Error ? error.message : 'MCP tool call failed';
      const isClientError = ['Invalid JSON body', 'Body must be a JSON object'].includes(message);
      const isArgumentError = error instanceof ToolArgumentValidationError;
      const isUnavailable = error instanceof McpServerUnavailableError;
      const status = message === 'Request too large' ? 413 : isClientError ? 400 :
        isArgumentError ? 422 : isUnavailable ? 503 : 502;
      sendJson(res, status, {
        error: status === 413 ? 'Request too large' : isClientError ? 'Invalid request body' :
          isArgumentError ? 'Tool arguments do not satisfy the input schema' :
          isUnavailable ? 'MCP server is not available' : 'MCP tool execution failed',
      });
    }
  };
}
