// @security NIST SP 800-53 SC-5 / SI-10, OWASP ASVS L2 V5.1, CWE-400 / CWE-770.
import assert from 'node:assert/strict';
import { createServer, type Server as HttpServer } from 'node:http';
import { once } from 'node:events';
import { it } from 'node:test';
import { Server as McpServer } from '@modelcontextprotocol/sdk/server/index.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { McpHostPool } from '../src/host/mcp-host-pool.js';
import { createBoundedSsePostFetch } from '../src/host/sse-post-limit.js';

async function listen(server: HttpServer): Promise<string> {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('missing address');
  return `http://127.0.0.1:${address.port}`;
}
async function close(server: HttpServer): Promise<void> {
  server.closeAllConnections();
  if (server.listening) await new Promise<void>((done) => server.close(() => done()));
}

it('bounds real MCP SSE POSTs that outlive JSON-RPC timeouts and recovers after header deadlines', { timeout: 10000 }, async () => {
  const mcp = new McpServer({ name: 'post-limit-fixture', version: '1' }, { capabilities: { tools: {} } });
  mcp.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{
    name: 'echo', inputSchema: { type: 'object', properties: { value: { type: 'string' } }, required: ['value'] },
  }] }));
  mcp.setRequestHandler(CallToolRequestSchema, async request => ({
    content: [{ type: 'text', text: String(request.params.arguments?.value) }],
  }));
  const transports = new Map<string, SSEServerTransport>();
  let hold = false;
  let held = 0;
  let closed = 0;
  let started!: () => void;
  let allClosed!: () => void;
  const twoStarted = new Promise<void>(resolve => { started = resolve; });
  const bothClosed = new Promise<void>(resolve => { allClosed = resolve; });
  const upstream = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/sse') {
      const transport = new SSEServerTransport('/messages', res);
      transports.set(transport.sessionId, transport);
      void mcp.connect(transport).catch(() => res.destroy());
    } else if (req.method === 'POST' && url.pathname === '/messages') {
      if (hold) {
        req.resume();
        req.on('end', () => {
          held++;
          res.on('close', () => { if (++closed === 2) allClosed(); });
          if (held === 2) started();
          // Deliberately never send response headers or dispatch this fixture request.
        });
        return;
      }
      const transport = transports.get(url.searchParams.get('sessionId') ?? '');
      if (!transport) { res.writeHead(404).end(); return; }
      void transport.handlePostMessage(req, res).catch(() => { if (!res.headersSent) res.writeHead(500).end(); });
    } else res.writeHead(404).end();
  });
  const url = await listen(upstream);
  const pool = new McpHostPool(undefined, {
    allowedServers: ['fixture'], allowedTools: ['fixture:echo'], rateLimitPerMinute: 100,
    sseMaxPendingPosts: 2, ssePostHeaderTimeoutMs: 1500,
  });
  pool.registerServer('fixture', { type: 'sse', url: `${url}/sse` });
  try {
    await pool.connectServer('fixture');
    hold = true;
    const first = assert.rejects(pool.callTool('fixture', 'echo', { value: 'one' }, { timeoutMs: 300 }));
    const second = assert.rejects(pool.callTool('fixture', 'echo', { value: 'two' }, { timeoutMs: 300 }));
    await twoStarted;
    await assert.rejects(pool.callTool('fixture', 'echo', { value: 'three' }, { timeoutMs: 300 }), /capacity exceeded/);
    await Promise.all([first, second]);
    assert.equal(held, 2, 'the failed third call and cancellation messages never reached the server');
    hold = false;
    await bothClosed;
    assert.equal(closed, 2, 'header deadline aborts both hanging HTTP connections');
    const result = await pool.callTool('fixture', 'echo', { value: 'recovered' }, { timeoutMs: 2000 }) as { content: Array<{ text: string }> };
    assert.equal(result.content[0]?.text, 'recovered');
    assert.equal(pool.isReady(), true);
  } finally {
    await pool.close();
    await mcp.close();
    await close(upstream);
  }
});

it('bounds header wait, propagates abort, isolates transports, and rejects relaxed limits', { timeout: 10000 }, async () => {
  for (const limits of [
    { maxPending: 0, headerTimeoutMs: 1 }, { maxPending: 65, headerTimeoutMs: 1 },
    { maxPending: 1, headerTimeoutMs: 0 }, { maxPending: 1, headerTimeoutMs: 25001 },
    { maxPending: 1.5, headerTimeoutMs: 1 }, { maxPending: 1, headerTimeoutMs: NaN },
  ]) assert.throws(() => createBoundedSsePostFetch(limits), /limits/);
  assert.throws(() => new McpHostPool(undefined, { sseMaxPendingPosts: 65 }), /limits/);
  const server = createServer((req, res) => {
    if (req.url === '/hang') { req.resume(); return; }
    res.writeHead(204).end();
  });
  const url = await listen(server);
  try {
    const config = { maxPending: 1, headerTimeoutMs: 700 };
    const first = createBoundedSsePostFetch(config);
    config.maxPending = 99; // Mutating caller state cannot relax the installed cap.
    const separate = createBoundedSsePostFetch({ maxPending: 1, headerTimeoutMs: 700 });
    const abort = new AbortController();
    const pending = assert.rejects(first(`${url}/hang`, { method: 'POST', signal: abort.signal }));
    await assert.rejects(first(`${url}/ok`, { method: 'POST' }), /capacity/);
    assert.equal((await separate(`${url}/ok`, { method: 'POST' })).status, 204);
    abort.abort();
    await pending;
    assert.equal((await first(`${url}/ok`, { method: 'POST' })).status, 204);
    const requestAbort = new AbortController();
    const request = new Request(`${url}/hang`, { method: 'POST', signal: requestAbort.signal });
    requestAbort.abort();
    await assert.rejects(first(request));
    assert.equal((await first(`${url}/ok`, { method: 'POST' })).status, 204);
    const short = createBoundedSsePostFetch({ maxPending: 1, headerTimeoutMs: 80 });
    const start = performance.now();
    await assert.rejects(short(`${url}/hang`, { method: 'POST' }));
    assert.ok(performance.now() - start < 2000);
    assert.equal((await short(`${url}/ok`, { method: 'POST' })).status, 204);
  } finally {
    await close(server);
  }
});

it('retains SDK same-origin redirects while rejecting cross-origin POST redirects', { timeout: 10000 }, async () => {
  let externalHits = 0;
  const external = createServer((_req, res) => { externalHits++; res.writeHead(200).end(); });
  const externalUrl = await listen(external);
  const mcp = new McpServer({ name: 'redirect-fixture', version: '1' }, { capabilities: { tools: {} } });
  mcp.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{
    name: 'echo', inputSchema: { type: 'object', properties: { value: { type: 'string' } }, required: ['value'] },
  }] }));
  mcp.setRequestHandler(CallToolRequestSchema, async request => ({
    content: [{ type: 'text', text: String(request.params.arguments?.value) }],
  }));
  const transports = new Map<string, SSEServerTransport>();
  let crossOrigin = false;
  let redirects = 0;
  const upstream = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/sse') {
      const transport = new SSEServerTransport('/messages', res);
      transports.set(transport.sessionId, transport);
      void mcp.connect(transport).catch(() => res.destroy());
    } else if (req.method === 'POST' && url.pathname === '/messages') {
      redirects++;
      req.resume();
      res.writeHead(307, { location: crossOrigin ? `${externalUrl}/stolen` : `/real${url.search}` }).end();
    } else if (req.method === 'POST' && url.pathname === '/real') {
      const transport = transports.get(url.searchParams.get('sessionId') ?? '');
      if (!transport) { res.writeHead(404).end(); return; }
      void transport.handlePostMessage(req, res).catch(() => { if (!res.headersSent) res.writeHead(500).end(); });
    } else res.writeHead(404).end();
  });
  const url = await listen(upstream);
  const pool = new McpHostPool(undefined, { allowedServers: ['fixture'], allowedTools: ['fixture:echo'] });
  pool.registerServer('fixture', { type: 'sse', url: `${url}/sse` });
  try {
    await pool.connectServer('fixture');
    const result = await pool.callTool('fixture', 'echo', { value: 'ok' }, { timeoutMs: 2000 }) as { content: Array<{ text: string }> };
    assert.equal(result.content[0]?.text, 'ok');
    assert.ok(redirects >= 3); // initialization, discovery and call
    crossOrigin = true;
    await assert.rejects(pool.callTool('fixture', 'echo', { value: 'not sent' }, { timeoutMs: 1000 }));
    assert.equal(externalHits, 0);
  } finally {
    await pool.close();
    await mcp.close();
    await close(upstream);
    await close(external);
  }
});
