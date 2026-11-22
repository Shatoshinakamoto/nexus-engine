// @security NIST SP 800-53 SC-5 / SI-10, OWASP ASVS L2 V5.1, CWE-400 / CWE-770.
import assert from 'node:assert/strict';
import { createServer, type Server as HttpServer } from 'node:http';
import { describe, it } from 'node:test';
import { Server as McpServer } from '@modelcontextprotocol/sdk/server/index.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { SseEventByteCounter, limitSseResponse } from '../src/host/sse-event-limit.js';
import { createGatewayHttpHandler } from '../src/host/gateway-http.js';
import { McpHostPool, waitForMcpOpening } from '../src/host/mcp-host-pool.js';

const bytes = (text: string) => new TextEncoder().encode(text);

async function listen(server: HttpServer): Promise<string> {
  await new Promise<void>((ok, fail) => { server.once('error', fail); server.listen(0, '127.0.0.1', ok); });
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('missing address');
  return `http://127.0.0.1:${addr.port}`;
}
async function close(server: HttpServer) {
  server.closeAllConnections();
  await new Promise<void>((ok, fail) => server.close(error => error ? fail(error) : ok()));
}
function poolFor(url: string, verifyRegistryBeforeCall = false) {
  const pool = new McpHostPool(undefined, { allowedServers: ['fixture'], allowedTools: ['fixture:echo'], rateLimitPerMinute: 100, verifyRegistryBeforeCall });
  pool.registerServer('fixture', { type: 'sse', url: `${url}/sse` });
  return pool;
}

function makeUpstream(hugeDiscovery = false) {
  const mcp = new McpServer({ name: 'bounded-sse-fixture', version: '1' }, { capabilities: { tools: {} } });
  let effects = 0;
  let schemaMaxLength = 40;
  let opens = 0;
  let rejectPosts = false;
  let notifyRejectedClosed!: () => void;
  const rejectedClosed = new Promise<void>(resolve => { notifyRejectedClosed = resolve; });
  let endStream: (() => void) | undefined;
  let notifyHang!: () => void;
  const hangStarted = new Promise<void>(resolve => { notifyHang = resolve; });
  mcp.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{
    name: 'echo', description: hugeDiscovery ? 'x'.repeat(2 * 1024 * 1024) : 'echo',
    inputSchema: { type: 'object', properties: { value: { type: 'string', maxLength: schemaMaxLength } }, required: ['value'] },
  }] }));
  mcp.setRequestHandler(CallToolRequestSchema, async request => {
    const value = String(request.params.arguments?.value);
    if (value === 'hang') { notifyHang(); return new Promise(() => {}); }
    if (value === 'large') { effects += 1; return { content: [{ type: 'text', text: 'x'.repeat(2 * 1024 * 1024) }] }; }
    if (value === 'medium') return { content: [{ type: 'text', text: 'x'.repeat(128 * 1024) }] };
    return { content: [{ type: 'text', text: `echo:${value}` }] };
  });
  const transports = new Map<string, SSEServerTransport>();
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/sse') {
      opens += 1;
      endStream = () => res.end();
      const transport = new SSEServerTransport('/messages', res);
      transports.set(transport.sessionId, transport);
      void mcp.connect(transport).catch(() => res.destroy());
    } else if (req.method === 'POST' && url.pathname === '/messages') {
      if (rejectPosts) {
        res.on('close', notifyRejectedClosed);
        res.writeHead(500, { 'content-type': 'text/plain' });
        res.write('upstream-secret-do-not-copy'); // Deliberately never finishes unless the client cancels.
        return;
      }
      const transport = transports.get(url.searchParams.get('sessionId') ?? '');
      if (!transport) { res.writeHead(404).end(); return; }
      void transport.handlePostMessage(req, res).catch(() => { if (!res.headersSent) res.writeHead(500).end(); });
    } else res.writeHead(404).end();
  });
  return { mcp, server, effects: () => effects, opens: () => opens, hangStarted, disconnect: () => endStream?.(),
    rejectPosts: (enabled: boolean) => { rejectPosts = enabled; }, rejectedClosed,
    setSchemaMaxLength: (value: number) => { schemaMaxLength = value; } };
}

describe('SSE event byte limit', () => {
  it('bounds opening time and recognizes transport closure during opening', async () => {
    const never = new Promise<never>(() => {});
    await assert.rejects(waitForMcpOpening(never, never, 20), /timed out/);
    await assert.rejects(waitForMcpOpening(never, Promise.reject(new Error('closed')), 1000), /closed/);
    await waitForMcpOpening(Promise.resolve(), never, 1000);
  });

  it('counts per event across fragmented LF, CRLF, CR and multi-byte payloads', () => {
    for (const newline of ['\n', '\r\n', '\r']) {
      const event = `data:☺${newline}data:b${newline}${newline}`;
      const raw = bytes(event);
      for (let split = 0; split <= raw.length; split++) {
        const exact = new SseEventByteCounter(raw.length);
        assert.equal(exact.accept(raw.subarray(0, split)), true);
        assert.equal(exact.accept(raw.subarray(split)), true);
        // CR-only blank lines take effect once the next byte arrives.
        assert.equal(exact.accept(bytes('data:a' + newline + newline)), true);
        const tooSmall = new SseEventByteCounter(raw.length - 1);
        assert.equal(tooSmall.accept(raw), false);
      }
    }
    const c = new SseEventByteCounter(10);
    assert.equal(c.accept(bytes('12345')), true);
    assert.equal(c.accept(bytes('67890')), true);
    assert.equal(c.accept(bytes('1')), false);
    const comments = new SseEventByteCounter(8);
    assert.equal(comments.accept(bytes(':a\n:b\n')), true);
    assert.equal(comments.accept(bytes(':c\n')), false);
  });

  it('preserves response metadata and passes multiple events through', async () => {
    const original = new Response('data:a\n\ndata:b\n\n', { status: 200, headers: { 'content-type': 'text/event-stream' } });
    let disconnected = 0;
    const guarded = limitSseResponse(original, () => { disconnected += 1; }, 8);
    assert.equal(guarded.status, original.status);
    assert.equal(guarded.headers.get('content-type'), 'text/event-stream');
    assert.equal(guarded.url, original.url);
    const data = await new Response(guarded.body).text();
    assert.equal(data, 'data:a\n\ndata:b\n\n');
    assert.equal(disconnected, 1);
    const other = new Response('no', { status: 500 });
    assert.equal(limitSseResponse(other, () => {}), other);
  });

  it('signals read errors but not intentional consumer cancellation', async () => {
    let errors = 0;
    const broken = new Response(new ReadableStream<Uint8Array>({
      start(controller) { controller.error(new Error('fixture network failure')); },
    }), { headers: { 'content-type': 'text/event-stream' } });
    await assert.rejects(new Response(limitSseResponse(broken, () => { errors++; }).body).text(), /fixture network failure/);
    assert.equal(errors, 1);
    let cancelled = 0;
    const open = new Response(new ReadableStream<Uint8Array>({ cancel() { cancelled++; } }),
      { headers: { 'content-type': 'text/event-stream' } });
    const guarded = limitSseResponse(open, () => { errors++; });
    await guarded.body!.cancel();
    assert.equal(cancelled, 1);
    assert.equal(errors, 1);
  });

  it('allows many small events, then closes and invalidates after an oversized tool result', { timeout: 15000 }, async () => {
    const upstream = makeUpstream();
    const url = await listen(upstream.server);
    const pool = poolFor(url);
    const token = '0123456789abcdef0123456789abcdef';
    const handler = createGatewayHttpHandler(pool, token, { 'fixture:echo': 'readonly' });
    const api = createServer((req, res) => { void handler(req, res); });
    try {
      await pool.connectServer('fixture');
      const apiUrl = await listen(api);
      for (let i = 0; i < 17; i++) {
        const result = await pool.callTool('fixture', 'echo', { value: 'medium' }) as { content: Array<{ text: string }> };
        assert.equal(result.content[0]!.text.length, 128 * 1024);
      }
      const response = await fetch(`${apiUrl}/v1/tools/call`, { method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ server: 'fixture', tool: 'echo', arguments: { value: 'large' } }),
      });
      assert.equal(response.status, 502);
      assert.doesNotMatch(JSON.stringify(await response.json()), /xxxxx/);
      assert.equal(upstream.effects(), 1); // An effect may have happened before the response was rejected.
      assert.equal(pool.isReady(), false);
      assert.deepEqual(pool.listTools(), []);
      assert.deepEqual(pool.serverStatuses(), [{ name: 'fixture', state: 'connection_closed' }]);
      assert.equal((await fetch(`${apiUrl}/ready`)).status, 503);
      assert.equal((await fetch(`${apiUrl}/v1/tools`, { headers: { authorization: `Bearer ${token}` } })).status, 503);
      await assert.rejects(pool.callTool('fixture', 'echo', { value: 'later' }), /not connected/);
      assert.equal(upstream.effects(), 1);
    } finally {
      if (api.listening) await close(api);
      await pool.close();
      await upstream.mcp.close();
      await close(upstream.server);
    }
  });

  it('blocks an SSE tool when its schema changes silently before dispatch', { timeout: 10000 }, async () => {
    const upstream = makeUpstream();
    const url = await listen(upstream.server);
    const pool = poolFor(url, true);
    try {
      await pool.connectServer('fixture');
      const initial = await pool.callTool('fixture', 'echo', { value: 'ok' }) as { content: Array<{ text: string }> };
      assert.equal(initial.content[0]?.text, 'echo:ok');
      upstream.setSchemaMaxLength(41); // no list_changed notification
      await assert.rejects(pool.callTool('fixture', 'echo', { value: 'large' }), /not connected/);
      assert.equal(upstream.effects(), 0);
      assert.deepEqual(pool.serverStatuses(), [{ name: 'fixture', state: 'schema_drift' }]);
    } finally {
      await pool.close();
      await upstream.mcp.close();
      await close(upstream.server);
    }
  });

  it('cancels non-2xx POST error bodies without copying them', { timeout: 10000 }, async () => {
    const upstream = makeUpstream();
    const url = await listen(upstream.server);
    const pool = poolFor(url);
    try {
      await pool.connectServer('fixture');
      upstream.rejectPosts(true);
      await assert.rejects(pool.callTool('fixture', 'echo', { value: 'error' }, { timeoutMs: 2000 }), error => {
        assert.doesNotMatch(String(error), /upstream-secret-do-not-copy/);
        return true;
      });
      await upstream.rejectedClosed;
      upstream.rejectPosts(false);
      const result = await pool.callTool('fixture', 'echo', { value: 'recovered' }) as { content: Array<{ text: string }> };
      assert.equal(result.content[0]?.text, 'echo:recovered');
    } finally {
      await pool.close();
      await upstream.mcp.close();
      await close(upstream.server);
    }
  });

  it('withdraws the registry on unexpected SSE EOF rather than reconnecting silently', { timeout: 10000 }, async () => {
    const upstream = makeUpstream();
    const url = await listen(upstream.server);
    const pool = poolFor(url);
    try {
      await pool.connectServer('fixture');
      const pending = pool.callTool('fixture', 'echo', { value: 'hang' }, { timeoutMs: 8000 });
      await upstream.hangStarted;
      upstream.disconnect();
      await assert.rejects(pending);
      assert.equal(pool.isReady(), false);
      assert.deepEqual(pool.listTools(), []);
      assert.deepEqual(pool.serverStatuses(), [{ name: 'fixture', state: 'connection_closed' }]);
      await assert.rejects(pool.callTool('fixture', 'echo', { value: 'later' }), /not connected/);
      assert.equal(upstream.opens(), 1);
    } finally {
      await pool.close();
      await upstream.mcp.close();
      await close(upstream.server);
    }
  });

  it('fails discovery on an oversized tool-list event before publishing', { timeout: 10000 }, async () => {
    const upstream = makeUpstream(true);
    const url = await listen(upstream.server);
    const pool = poolFor(url);
    try {
      await assert.rejects(pool.connectServer('fixture'));
      assert.equal(pool.isReady(), false);
      assert.deepEqual(pool.listTools(), []);
    } finally {
      await pool.close();
      await upstream.mcp.close();
      await close(upstream.server);
    }
  });

  it('fails the opening handshake when a stream overflows before the endpoint event', { timeout: 10000 }, async () => {
    const upstream = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write('data:' + 'x'.repeat(2 * 1024 * 1024));
    });
    const url = await listen(upstream);
    const pool = poolFor(url);
    try {
      await assert.rejects(pool.connectServer('fixture'));
      assert.equal(pool.isReady(), false);
      assert.deepEqual(pool.listTools(), []);
    } finally {
      await pool.close();
      await close(upstream);
    }
  });
});
