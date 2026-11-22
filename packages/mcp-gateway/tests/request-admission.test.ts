// @security NIST SP 800-53 SC-5 / SI-10, OWASP ASVS L2 V5.1, CWE-400 / CWE-770.
import assert from 'node:assert/strict';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { connect, type Socket } from 'node:net';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { it } from 'node:test';
import { createGatewayHttpHandler } from '../src/host/gateway-http.js';
import { McpHostPool } from '../src/host/mcp-host-pool.js';

const token = '0123456789abcdef0123456789abcdef';
const call = { server: 'fixture', tool: 'dangerous_delete', arguments: { id: 'success' } };
const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };

async function partial(port: number): Promise<{ socket: Socket; response: Promise<string> }> {
  const socket = connect(port, '127.0.0.1');
  await once(socket, 'connect');
  let data = '';
  const response = new Promise<string>((resolveResponse, reject) => {
    socket.on('data', (chunk) => { data += chunk.toString(); });
    socket.once('end', () => resolveResponse(data));
    socket.once('error', reject);
  });
  socket.write(`POST /v1/tools/call HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ${token}\r\nContent-Type: application/json\r\nContent-Length: 10000\r\n\r\n{`);
  return { socket, response };
}

it('bounds partial uploads before dispatch, expires trickles, and recovers for a real MCP call', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'nexus-admission-'));
  const marker = join(dir, 'executed.txt');
  const pool = new McpHostPool(undefined, {
    allowedServers: ['fixture'], allowedTools: ['fixture:dangerous_delete'], rateLimitPerMinute: 20, redactSecrets: true,
  });
  pool.registerServer('fixture', {
    type: 'stdio', command: process.execPath,
    args: [resolve(dirname(fileURLToPath(import.meta.url)), 'fixtures/mock-mcp-bridge-stdio.mjs')],
    env: { NEXUS_BRIDGE_MARKER: marker },
  });
  const sockets: Socket[] = [];
  let seen = 0;
  let notify!: () => void;
  const twoRequests = new Promise<void>((done) => { notify = done; });
  const handler = createGatewayHttpHandler(pool, token, { 'fixture:dangerous_delete': 'destructive' }, {
    maxConcurrentCalls: 2, bodyReadTimeoutMs: 600,
  });
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    if (++seen === 2) notify();
    void handler(req, res);
  });
  let trickle: ReturnType<typeof setInterval> | undefined;
  try {
    await pool.connectServer('fixture');
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('missing test address');
    const a = await partial(address.port); sockets.push(a.socket);
    const b = await partial(address.port); sockets.push(b.socket);
    await twoRequests;
    // Keep sending bytes, demonstrating an absolute rather than idle timeout.
    trickle = setInterval(() => { if (!a.socket.destroyed) a.socket.write(' '); }, 30);
    const busy = await fetch(`http://127.0.0.1:${address.port}/v1/tools/call`, {
      method: 'POST', headers, body: JSON.stringify(call),
    });
    assert.equal(busy.status, 503);
    assert.equal(busy.headers.get('connection'), 'close');
    const responses = await Promise.all([a.response, b.response]);
    clearInterval(trickle); trickle = undefined;
    for (const response of responses) {
      assert.match(response, /^HTTP\/1\.1 408 /);
      assert.match(response.toLowerCase(), /connection: close/);
    }
    await assert.rejects(readFile(marker), { code: 'ENOENT' });
    const accepted = await fetch(`http://127.0.0.1:${address.port}/v1/tools/call`, {
      method: 'POST', headers, body: JSON.stringify(call),
    });
    assert.equal(accepted.status, 200);
    assert.equal(await readFile(marker, 'utf8'), 'success\n');
  } finally {
    if (trickle) clearInterval(trickle);
    for (const socket of sockets) socket.destroy();
    server.closeAllConnections();
    if (server.listening) await new Promise<void>((done) => server.close(() => done()));
    await pool.close();
    await rm(dir, { recursive: true, force: true });
  }
});

it('releases upload capacity after disconnect and rejects invalid limit overrides', async () => {
  let calls = 0;
  const pool = { callTool: async () => { calls++; return {}; } } as unknown as McpHostPool;
  assert.throws(() => createGatewayHttpHandler(pool, token, {}, { maxConcurrentCalls: 65 }), /limits/);
  assert.throws(() => createGatewayHttpHandler(pool, token, {}, { bodyReadTimeoutMs: 10_001 }), /limits/);
  let seen!: () => void;
  let aborted!: () => void;
  const ready = new Promise<void>((done) => { seen = done; });
  const disconnected = new Promise<void>((done) => { aborted = done; });
  const handler = createGatewayHttpHandler(pool, token, {}, { maxConcurrentCalls: 1, bodyReadTimeoutMs: 1000 });
  const server = createServer((req, res) => {
    req.once('aborted', aborted);
    void handler(req, res);
    seen();
  });
  let socket: Socket | undefined;
  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('missing test address');
    const upload = await partial(address.port);
    socket = upload.socket;
    // Destroying this local client can reject its response promise.
    void upload.response.catch(() => {});
    await ready;
    socket.destroy();
    await disconnected;
    await new Promise<void>((done) => setImmediate(done));
    const response = await fetch(`http://127.0.0.1:${address.port}/v1/tools/call`, {
      method: 'POST', headers, body: JSON.stringify(call),
    });
    assert.equal(response.status, 200);
    assert.equal(calls, 1);
  } finally {
    socket?.destroy();
    server.closeAllConnections();
    if (server.listening) await new Promise<void>((done) => server.close(() => done()));
  }
});

it('retains admission through execution and releases it after errors and oversized bodies', async () => {
  let started!: () => void;
  const executing = new Promise<void>((done) => { started = done; });
  let release!: () => void;
  const finish = new Promise<void>((done) => { release = done; });
  let calls = 0;
  const pool = {
    callTool: async () => {
      calls++;
      if (calls === 1) { started(); await finish; throw new Error('private failure'); }
      return {};
    },
  } as unknown as McpHostPool;
  const handler = createGatewayHttpHandler(pool, token, {}, { maxConcurrentCalls: 1, bodyReadTimeoutMs: 1000 });
  const server = createServer((req, res) => { void handler(req, res); });
  try {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('missing test address');
    const url = `http://127.0.0.1:${address.port}/v1/tools/call`;
    const post = (body: string) => fetch(url, { method: 'POST', headers, body });
    const first = post(JSON.stringify(call));
    await executing;
    assert.equal((await post(JSON.stringify(call))).status, 503);
    assert.equal(calls, 1);
    release();
    const failed = await first;
    assert.equal(failed.status, 502);
    assert.deepEqual(await failed.json(), { error: 'MCP tool execution failed' });
    const malformed = await post('{');
    assert.equal(malformed.status, 400);
    const large = await post(JSON.stringify({ ...call, padding: 'x'.repeat(270_000) }));
    assert.equal(large.status, 413);
    assert.equal(large.headers.get('connection'), 'close');
    assert.equal(calls, 1);
    assert.equal((await post(JSON.stringify(call))).status, 200);
    assert.equal(calls, 2);
  } finally {
    release();
    server.closeAllConnections();
    if (server.listening) await new Promise<void>((done) => server.close(() => done()));
  }
});
