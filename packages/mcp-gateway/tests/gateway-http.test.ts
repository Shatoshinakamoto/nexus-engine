// =============================================================================
// File: packages/mcp-gateway/tests/gateway-http.test.ts
// Purpose: Tiered boundary tests for the authenticated MCP Gateway service API.
// Security: Tests authentication and authorization boundaries (CWE-306, CWE-862).
// =============================================================================

import assert from 'node:assert/strict';
import { createServer, type Server as HttpServer } from 'node:http';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { Server as McpServer } from '@modelcontextprotocol/sdk/server/index.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import { createGatewayHttpHandler, parseGatewayConfig } from '../src/host/gateway-http.js';
import { McpHostPool } from '../src/host/mcp-host-pool.js';

const token = '0123456789abcdef0123456789abcdef';
const validEnv = {
  NEXUS_MCP_GATEWAY_TOKEN: token,
  NEXUS_MCP_SERVERS: JSON.stringify([{ name: 'filesystem', options: { type: 'stdio', command: 'node' } }]),
  NEXUS_MCP_ALLOWED_TOOLS: 'filesystem:read_file,filesystem:delete_file',
  NEXUS_MCP_TOOL_POLICIES: JSON.stringify({
    'filesystem:read_file': 'readonly',
    'filesystem:delete_file': 'destructive',
  }),
};

function listenTestServer(server: HttpServer): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') return reject(new Error('No TCP test address'));
      resolve({
        url: `http://127.0.0.1:${address.port}`,
        close: () => new Promise<void>((done, fail) => server.close((error) => error ? fail(error) : done())),
      });
    });
  });
}

function startTestServer(handler: ReturnType<typeof createGatewayHttpHandler>): Promise<{ url: string; close: () => Promise<void> }> {
  return listenTestServer(createServer((req, res) => { void handler(req, res); }));
}

describe('MCP Gateway HTTP service security boundaries', () => {
  it('requires static server, tool allow-list, explicit risk policy, and loopback binding', () => {
    const parsed = parseGatewayConfig(validEnv);
    assert.equal(parsed.host, '127.0.0.1');
    assert.equal(parsed.toolPolicies['filesystem:delete_file'], 'destructive');
    assert.throws(() => parseGatewayConfig({ ...validEnv, NEXUS_MCP_ALLOWED_TOOLS: '' }), /explicitly list/);
    assert.throws(() => parseGatewayConfig({ ...validEnv, NEXUS_MCP_GATEWAY_HOST: '0.0.0.0' }), /loopback/);
    assert.throws(() => parseGatewayConfig({ ...validEnv, NEXUS_MCP_TOOL_POLICIES: '{}' }), /Every allowed/);
    assert.throws(() => parseGatewayConfig({ ...validEnv, NEXUS_MCP_ALLOWED_TOOLS: 'FILESYSTEM:read_file' }), /unconfigured server/);
    assert.throws(() => parseGatewayConfig({ ...validEnv, NEXUS_MCP_TOOL_POLICIES: JSON.stringify({
      'filesystem:READ_FILE': 'readonly', 'filesystem:delete_file': 'destructive',
    }) }), /unallowed tool/);
    assert.throws(() => parseGatewayConfig({ ...validEnv, NEXUS_MCP_GATEWAY_TOKEN: 'short' }), /32 bytes/);
  });

  it('rejects unauthenticated calls and forwards only authenticated registered call fields', async () => {
    let calls = 0;
    const fakePool = {
      listTools: () => [],
      callTool: async (server: string, tool: string, args: Record<string, unknown>) => {
        calls += 1;
        return { server, tool, args };
      },
    } as unknown as McpHostPool;
    const handler = createGatewayHttpHandler(fakePool, token, { 'filesystem:read_file': 'readonly' });
    const api = await startTestServer(handler);
    try {
      const denied = await fetch(`${api.url}/v1/tools/call`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ server: 'filesystem', tool: 'read_file', arguments: {} }),
      });
      assert.equal(denied.status, 401);
      const deniedRegistry = await fetch(`${api.url}/v1/tools`);
      assert.equal(deniedRegistry.status, 401);
      assert.equal(calls, 0);

      const accepted = await fetch(`${api.url}/v1/tools/call`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ server: 'filesystem', tool: 'read_file', arguments: { path: 'notes.txt' }, approved: true }),
      });
      assert.equal(accepted.status, 200);
      assert.deepEqual(await accepted.json(), {
        result: { server: 'filesystem', tool: 'read_file', args: { path: 'notes.txt' } },
      });
      assert.equal(calls, 1);
    } finally {
      await api.close();
    }
  });

  it('bounds request bodies before invoking an MCP server', async () => {
    let calls = 0;
    const fakePool = {
      listTools: () => [],
      callTool: async () => { calls += 1; return {}; },
    } as unknown as McpHostPool;
    const api = await startTestServer(createGatewayHttpHandler(fakePool, token, {}));
    try {
      const response = await fetch(`${api.url}/v1/tools/call`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ server: 'filesystem', tool: 'read_file', arguments: { payload: 'x'.repeat(270_000) } }),
      });
      assert.equal(response.status, 413);
      assert.equal(calls, 0);
    } finally {
      await api.close();
    }
  });

  it('sanitizes upstream failures and releases the in-flight slot for retries', async () => {
    let calls = 0;
    const fakePool = {
      listTools: () => [],
      callTool: async () => {
        calls += 1;
        if (calls === 1) throw new Error('upstream secret-bearing detail');
        return { content: [{ type: 'text', text: 'recovered' }] };
      },
    } as unknown as McpHostPool;
    const api = await startTestServer(createGatewayHttpHandler(fakePool, token, {}));
    const call = () => fetch(`${api.url}/v1/tools/call`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      body: JSON.stringify({ server: 'filesystem', tool: 'read_file', arguments: {} }),
    });
    try {
      const failed = await call();
      assert.equal(failed.status, 502);
      assert.deepEqual(await failed.json(), { error: 'MCP tool execution failed' });
      const recovered = await call();
      assert.equal(recovered.status, 200);
      assert.equal(calls, 2);
    } finally {
      await api.close();
    }
  });

  it('propagates HTTP disconnects as cancellation to the MCP call', async () => {
    let started!: () => void;
    const callStarted = new Promise<void>((resolveStarted) => { started = resolveStarted; });
    let cancelled = false;
    const fakePool = {
      listTools: () => [],
      callTool: async (_server: string, _tool: string, _args: Record<string, unknown>, options: { signal?: AbortSignal }) => {
        started();
        await new Promise<void>((_resolve, reject) => {
          options.signal?.addEventListener('abort', () => {
            cancelled = true;
            reject(new Error('cancelled'));
          }, { once: true });
        });
        return {};
      },
    } as unknown as McpHostPool;
    const api = await startTestServer(createGatewayHttpHandler(fakePool, token, {}));
    const controller = new AbortController();
    try {
      const pending = fetch(`${api.url}/v1/tools/call`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ server: 'filesystem', tool: 'read_file', arguments: {} }),
        signal: controller.signal,
      });
      await callStarted;
      controller.abort();
      await assert.rejects(pending);
      await new Promise((resolveWait) => setTimeout(resolveWait, 40));
      assert.equal(cancelled, true);
    } finally {
      await api.close();
    }
  });

  it('discovers and executes a real local stdio MCP server through the HTTP bridge', async () => {
    const pool = new McpHostPool(undefined, {
      allowedServers: ['fixture'],
      allowedTools: ['fixture:echo_read'],
      rateLimitPerMinute: 10,
      redactSecrets: true,
    });
    pool.registerServer('fixture', {
      type: 'stdio',
      command: process.execPath,
      args: [resolve(dirname(fileURLToPath(import.meta.url)), 'fixtures/mock-mcp-stdio.mjs')],
    });
    const [discovered, concurrentDiscovery] = await Promise.all([
      pool.connectServer('fixture'),
      pool.connectServer('fixture'),
    ]);
    assert.equal(discovered.length, 1);
    assert.equal(concurrentDiscovery.length, 1, 'concurrent connects should share one discovery');
    assert.equal(discovered[0]?.tool_name, 'echo_read');
    assert.equal((await pool.connectServer('fixture')).length, 1, 'repeated connects should reuse the active session');
    assert.equal(pool.listTools().length, 1);
    assert.throws(() => pool.registerServer('FIXTURE', {
      type: 'stdio', command: process.execPath,
    }), /already registered/i);
    const api = await startTestServer(createGatewayHttpHandler(pool, token, { 'fixture:echo_read': 'readonly' }));
    try {
      const registry = await fetch(`${api.url}/v1/tools`, {
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(registry.status, 200);
      const { tools } = await registry.json() as { tools: Array<{ id: string; side_effect_level: string; embedding: number[] }> };
      assert.equal(tools.length, 1);
      assert.equal(tools[0]?.id, 'fixture:echo_read');
      assert.equal(tools[0]?.side_effect_level, 'readonly');
      assert.equal(tools[0]?.embedding.length, 64);

      const response = await fetch(`${api.url}/v1/tools/call`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ server: 'fixture', tool: 'echo_read', arguments: { value: 'sk-supersecret1234' } }),
      });
      assert.equal(response.status, 200);
      const body = await response.json() as { result: { content: Array<{ text: string }> } };
      assert.equal(body.result.content[0]?.text, '{"value":"[REDACTED_API_KEY]"}');
    } finally {
      await api.close();
      await pool.close();
    }
  });

  it('executes the counting large-output stdio fixture used by proxy archival tests', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-bridge-fixture-'));
    const marker = resolve(dir, 'writes.txt');
    const pool = new McpHostPool(undefined, {
      allowedServers: ['fixture'],
      allowedTools: ['fixture:write_large'],
      rateLimitPerMinute: 10,
      redactSecrets: true,
    });
    pool.registerServer('fixture', {
      type: 'stdio',
      command: process.execPath,
      args: [resolve(dirname(fileURLToPath(import.meta.url)), 'fixtures/mock-mcp-bridge-stdio.mjs')],
      env: { NEXUS_BRIDGE_WRITE_MARKER: marker },
    });
    let api: Awaited<ReturnType<typeof startTestServer>> | undefined;
    try {
      const discovered = await pool.connectServer('fixture');
      assert.equal(discovered.length, 1);
      assert.equal(discovered[0]?.tool_name, 'write_large');
      assert.throws(() => pool.registerToolsDirect('fixture', [{ name: 'write_large', inputSchema: { type: 'object' } }]), /cannot alter a live MCP connection/);
      api = await startTestServer(createGatewayHttpHandler(pool, token, { 'fixture:write_large': 'write' }));
      const invalidCalls = [
        { id: 'not allowed!', options: { mode: 'safe', limit: 1 } },
        { id: 'bad-mode', options: { mode: 'dangerous', limit: 1 } },
        { id: 'too-large', options: { mode: 'safe', limit: 11 } },
        { id: 'missing', options: { mode: 'safe' } },
        { id: 'extra', unexpected: true },
      ];
      for (const args of invalidCalls) {
        const bad = await fetch(`${api.url}/v1/tools/call`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
          body: JSON.stringify({ server: 'fixture', tool: 'write_large', arguments: args }),
        });
        assert.equal(bad.status, 422);
        assert.doesNotMatch(JSON.stringify(await bad.json()), /dangerous|unexpected/);
      }
      await assert.rejects(pool.callTool('fixture', 'write_large', { id: 'invalid!', options: { mode: 'safe', limit: 1 } }), /input schema/);
      await assert.rejects(readFile(marker, 'utf8'), /ENOENT/, 'invalid calls must not reach the MCP tool');
      const response = await fetch(`${api.url}/v1/tools/call`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ server: 'fixture', tool: 'write_large', arguments: { id: 'first', options: { mode: 'safe', limit: 5 } } }),
      });
      assert.equal(response.status, 200);
      const body = await response.json() as { result: { content: Array<{ text: string }> } };
      assert.match(body.result.content[0]?.text ?? '', /raw_private_payload_marker/);
      assert.ok(body.result.content[0]!.text.length > 1000);
      assert.equal(await readFile(marker, 'utf8'), 'first\n');
    } finally {
      if (api) await api.close();
      await pool.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('fails discovery and publishes no tools for an unsupported MCP input schema', async () => {
    const pool = new McpHostPool(undefined, {
      allowedServers: ['fixture'],
      allowedTools: ['fixture:write_large'],
    });
    pool.registerServer('fixture', {
      type: 'stdio',
      command: process.execPath,
      args: [resolve(dirname(fileURLToPath(import.meta.url)), 'fixtures/mock-mcp-bridge-stdio.mjs')],
      env: { NEXUS_BRIDGE_BAD_SCHEMA: '1' },
    });
    try {
      await assert.rejects(pool.connectServer('fixture'), /input schema.*unsupported/);
      assert.equal(pool.listTools().length, 0);
      await assert.rejects(pool.callTool('fixture', 'write_large', { id: 'x' }), /not connected/);
    } finally {
      await pool.close();
    }
  });

  it('discovers and executes a real local SSE MCP server through the HTTP bridge', async () => {
    const mcpServer = new McpServer(
      { name: 'nexus-sse-fixture', version: '1.0.0' },
      { capabilities: { tools: {} } },
    );
    mcpServer.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: [{
        name: 'echo_sse',
        description: 'Echo a value through a local SSE MCP server',
        inputSchema: {
          type: 'object',
          properties: { value: { type: 'string' } },
          required: ['value'],
        },
      }],
    }));
    mcpServer.setRequestHandler(CallToolRequestSchema, async (request) => {
      const value = String(request.params.arguments?.value ?? '');
      if (value === 'hang') return new Promise(() => {});
      if (value === 'notify-drift') await mcpServer.sendToolListChanged();
      return { content: [{ type: 'text', text: `sse:${value}` }] };
    });

    const transports = new Map<string, SSEServerTransport>();
    const upstream = createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'GET' && url.pathname === '/sse') {
        const transport = new SSEServerTransport('/messages', res);
        transports.set(transport.sessionId, transport);
        void mcpServer.connect(transport).catch(() => res.destroy());
        return;
      }
      if (req.method === 'POST' && url.pathname === '/messages') {
        const transport = transports.get(url.searchParams.get('sessionId') ?? '');
        if (!transport) {
          res.writeHead(404).end();
          return;
        }
        void transport.handlePostMessage(req, res).catch(() => {
          if (!res.headersSent) res.writeHead(500).end();
        });
        return;
      }
      res.writeHead(404).end();
    });
    const upstreamApi = await listenTestServer(upstream);
    const pool = new McpHostPool(undefined, {
      allowedServers: ['sse-fixture'],
      allowedTools: ['sse-fixture:echo_sse'],
      rateLimitPerMinute: 10,
      redactSecrets: true,
    });
    pool.registerServer('sse-fixture', { type: 'sse', url: `${upstreamApi.url}/sse` });

    let gatewayApi: Awaited<ReturnType<typeof startTestServer>> | undefined;
    try {
      const cards = await pool.connectServer('sse-fixture');
      assert.equal(cards.length, 1);
      assert.equal(cards[0]?.id, 'sse-fixture:echo_sse');
      gatewayApi = await startTestServer(createGatewayHttpHandler(pool, token, {
        'sse-fixture:echo_sse': 'readonly',
      }));
      const response = await fetch(`${gatewayApi.url}/v1/tools/call`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({
          server: 'sse-fixture',
          tool: 'echo_sse',
          arguments: { value: 'sse-live' },
        }),
      });
      assert.equal(response.status, 200);
      const body = await response.json() as { result: { content: Array<{ text: string }> } };
      assert.equal(body.result.content[0]?.text, 'sse:sse-live');

      await assert.rejects(
        pool.callTool('sse-fixture', 'echo_sse', { value: 'hang' }, { timeoutMs: 50 }),
        /timed out|timeout/i,
      );
      const recovered = await pool.callTool('sse-fixture', 'echo_sse', { value: 'after-timeout' }) as {
        content: Array<{ text: string }>;
      };
      assert.equal(recovered.content[0]?.text, 'sse:after-timeout');
      await pool.callTool('sse-fixture', 'echo_sse', { value: 'notify-drift' });
      assert.equal(pool.isReady(), false);
      assert.deepEqual(pool.listTools(), []);
      await assert.rejects(pool.callTool('sse-fixture', 'echo_sse', { value: 'after-change' }), /not connected/);
      assert.equal((await fetch(`${gatewayApi.url}/ready`)).status, 503);
      const wrongMethod = await fetch(`${gatewayApi.url}/health`, { method: 'POST' });
      assert.equal(wrongMethod.status, 405);
      assert.equal(wrongMethod.headers.get('allow'), 'GET');
      const remoteSseEnv = {
        ...validEnv,
        NEXUS_MCP_SERVERS: JSON.stringify([{ name: 'filesystem', options: { type: 'sse', url: 'http://169.254.169.254/sse' } }]),
      };
      assert.throws(() => parseGatewayConfig(remoteSseEnv), /loopback host/);
      assert.equal(parseGatewayConfig({ ...remoteSseEnv, NEXUS_MCP_ALLOW_REMOTE_SSE: 'true' }).servers.length, 1);
    } finally {
      await gatewayApi?.close();
      await pool.close();
      await mcpServer.close();
      await upstreamApi.close();
    }
  });
});
