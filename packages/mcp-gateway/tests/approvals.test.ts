// =============================================================================
// File: packages/mcp-gateway/tests/approvals.test.ts
// Purpose: Tests of the owner-approval hook (desktop plan section 8, backend idea 11): configuration rules, the
//          queue (binding, one use, expiry, cap) and the HTTP flow (202, list and decide with the approver token
//          only, run once with a matching approval_id, refuse a changed argument or a reused id).
// Security: negative tests for NIST AC-5 (the gateway token cannot approve), CWE-345 (argument binding), CWE-294
//           (replay), CWE-400 (pending cap). The tokens are random per run; nothing here is a real secret.
// =============================================================================

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { describe, it } from 'node:test';
import { APPROVAL_TTL_MS, ApprovalQueue, MAX_PENDING, callDigest, canonicalJson } from '../src/host/approvals.js';
import { createGatewayHttpHandler, parseGatewayConfig } from '../src/host/gateway-http.js';
import type { McpHostPool } from '../src/host/mcp-host-pool.js';

const token = randomBytes(16).toString('hex');
const approver = randomBytes(16).toString('hex');
const env = {
  NEXUS_MCP_GATEWAY_TOKEN: token,
  NEXUS_MCP_SERVERS: JSON.stringify([{ name: 'fs', options: { type: 'stdio', command: 'node' } }]),
  NEXUS_MCP_ALLOWED_TOOLS: 'fs:read_file,fs:write_file',
  NEXUS_MCP_TOOL_POLICIES: JSON.stringify({ 'fs:read_file': 'readonly', 'fs:write_file': 'write' }),
};

describe('approval configuration', () => {
  it('is off by default, needs a separate approver token and lists allowed tools of any risk level', () => {
    assert.deepEqual(parseGatewayConfig(env).approvalTools, []);
    const on = parseGatewayConfig({ ...env, NEXUS_MCP_APPROVAL_TOOLS: 'fs:write_file', NEXUS_MCP_APPROVER_TOKEN: approver });
    assert.deepEqual(on.approvalTools, ['fs:write_file']);
    assert.throws(() => parseGatewayConfig({ ...env, NEXUS_MCP_APPROVAL_TOOLS: 'fs:write_file' }), /APPROVER_TOKEN/);
    assert.throws(() => parseGatewayConfig({ ...env, NEXUS_MCP_APPROVAL_TOOLS: 'fs:write_file', NEXUS_MCP_APPROVER_TOKEN: token }), /differ/);
    // A read-only tool may wait for the owner too: the desktop offers "Ask me first" for every tool, and until
    // 2026-12-22 that choice stopped the Gateway.
    const read = parseGatewayConfig({ ...env, NEXUS_MCP_APPROVAL_TOOLS: 'fs:read_file,fs:write_file', NEXUS_MCP_APPROVER_TOKEN: approver });
    assert.deepEqual(read.approvalTools, ['fs:read_file', 'fs:write_file']);
    assert.equal(read.toolPolicies['fs:read_file'], 'readonly', 'the hold does not change the risk level');
    // SECURITY: a name that is not allowed, or is listed twice, still stops the Gateway (CWE-20, CWE-636).
    for (const bad of ['fs:other', 'fs:Read_file', 'fs:read_file,fs:read_file', 'fs:write_file,fs:other']) {
      assert.throws(() => parseGatewayConfig({ ...env, NEXUS_MCP_APPROVAL_TOOLS: bad, NEXUS_MCP_APPROVER_TOKEN: approver }), /allowed tools, each once/, bad);
    }
    assert.throws(() => parseGatewayConfig({ ...env, NEXUS_MCP_APPROVER_TOKEN: approver }), /lists no tool/);
  });
});

describe('approval queue', () => {
  it('binds to the exact arguments, is used once and expires', () => {
    let t = 1_000;
    const q = new ApprovalQueue(() => t);
    const a = q.request('fs', 'write_file', { path: 'a.txt', content: 'x' })!;
    assert.equal(q.pending().length, 1);
    assert.equal(q.consume(a.id, 'fs', 'write_file', { path: 'a.txt', content: 'x' }), false, 'not approved yet');
    const b = q.request('fs', 'write_file', { path: 'b.txt' })!;
    assert.ok(q.decide(b.id, 'approve'));
    assert.equal(q.consume(b.id, 'fs', 'write_file', { path: 'c.txt' }), false, 'changed argument');
    assert.equal(q.consume(b.id, 'fs', 'write_file', { path: 'b.txt' }), false, 'spent by the mismatched try');
    const c = q.request('fs', 'write_file', { content: 'y', path: 'c.txt' })!;
    q.decide(c.id, 'approve');
    assert.ok(q.consume(c.id, 'fs', 'write_file', { path: 'c.txt', content: 'y' }), 'key order does not matter');
    assert.equal(q.consume(c.id, 'fs', 'write_file', { path: 'c.txt', content: 'y' }), false, 'used once');
    assert.ok(q.decide(a.id, 'decline'));
    assert.equal(q.decide(a.id, 'approve'), false, 'a declined id is gone');
    const d = q.request('fs', 'write_file', {})!;
    t += APPROVAL_TTL_MS;
    assert.equal(q.decide(d.id, 'approve'), false, 'expired');
  });

  it('caps pending approvals', () => {
    const q = new ApprovalQueue();
    for (let i = 0; i < MAX_PENDING; i++) assert.ok(q.request('fs', 'write_file', { i }));
    assert.equal(q.request('fs', 'write_file', { i: 'one more' }), null);
  });

  it('digests canonical JSON', () => {
    assert.equal(canonicalJson({ b: 1, a: [{ d: 2, c: 3 }] }), '{"a":[{"c":3,"d":2}],"b":1}');
    assert.equal(callDigest('s', 't', { a: 1, b: 2 }), callDigest('s', 't', { b: 2, a: 1 }));
    assert.notEqual(callDigest('s', 't', { a: 1 }), callDigest('s', 'u', { a: 1 }));
  });
});

describe('approval HTTP flow', () => {
  it('holds the call, lets only the approver decide, then runs it once', async () => {
    const ran: unknown[] = [];
    const pool = {
      listTools: () => [],
      isReady: () => true,
      callTool: async (_s: string, _t: string, args: Record<string, unknown>) => { ran.push(args); return { ok: true }; },
    } as unknown as McpHostPool;
    const queue = new ApprovalQueue();
    const handler = createGatewayHttpHandler(pool, token, { 'fs:read_file': 'readonly', 'fs:write_file': 'write' }, {},
      { queue, approverToken: approver, tools: ['fs:write_file'] });
    const server = createServer((req, res) => { void handler(req, res); });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;
    const call = (body: unknown) => fetch(`${base}/v1/tools/call`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify(body),
    });
    const as = (secret: string, path: string, body?: unknown) => fetch(`${base}${path}`, {
      method: body === undefined ? 'GET' : 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${secret}` },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    try {
      const read = await call({ server: 'fs', tool: 'read_file', arguments: { path: 'a' } });
      assert.equal(read.status, 200, 'tools without approval run as before');
      const args = { path: 'notes.txt', content: 'hello' };
      const held = await call({ server: 'fs', tool: 'write_file', arguments: args });
      assert.equal(held.status, 202);
      const { approval } = await held.json() as { approval: { id: string } };
      assert.match(approval.id, /^[0-9a-f]{32}$/);
      assert.equal(ran.length, 1, 'the write did not run');

      assert.equal((await as(token, '/v1/approvals')).status, 401, 'the gateway token cannot list approvals');
      assert.equal((await as(token, '/v1/approvals/decide', { id: approval.id, decision: 'approve' })).status, 401,
        'the gateway token cannot approve');
      const list = await (await as(approver, '/v1/approvals')).json() as { approvals: { id: string; arguments: unknown }[] };
      assert.deepEqual(list.approvals.map((a) => [a.id, a.arguments]), [[approval.id, args]]);
      assert.equal((await as(approver, '/v1/approvals/decide', { id: approval.id, decision: 'maybe' })).status, 400);
      assert.equal((await as(approver, '/v1/approvals/decide', { id: approval.id, decision: 'approve' })).status, 200);

      assert.equal((await call({ server: 'fs', tool: 'write_file', arguments: args, approval_id: 'nope' })).status, 403);
      const ok = await call({ server: 'fs', tool: 'write_file', arguments: args, approval_id: approval.id });
      assert.equal(ok.status, 200);
      assert.deepEqual(ran.at(-1), args);
      const again = await call({ server: 'fs', tool: 'write_file', arguments: args, approval_id: approval.id });
      assert.equal(again.status, 403, 'an approval is used once');
      assert.equal(ran.length, 2);

      const second = await (await call({ server: 'fs', tool: 'write_file', arguments: args })).json() as { approval: { id: string } };
      await as(approver, '/v1/approvals/decide', { id: second.approval.id, decision: 'approve' });
      const changed = await call({ server: 'fs', tool: 'write_file', arguments: { ...args, content: 'other' }, approval_id: second.approval.id });
      assert.equal(changed.status, 403, 'a changed argument is not covered');
      assert.equal(ran.length, 2);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it('holds a read-only tool too: nothing is read before the owner says yes, and a no stays a no', async () => {
    const ran: unknown[] = [];
    const pool = {
      listTools: () => [],
      isReady: () => true,
      callTool: async (_s: string, t: string, args: Record<string, unknown>) => { ran.push([t, args]); return { ok: true }; },
    } as unknown as McpHostPool;
    const config = parseGatewayConfig({ ...env, NEXUS_MCP_APPROVAL_TOOLS: 'fs:read_file', NEXUS_MCP_APPROVER_TOKEN: approver });
    const handler = createGatewayHttpHandler(pool, token, config.toolPolicies, {},
      { queue: new ApprovalQueue(), approverToken: approver, tools: config.approvalTools });
    const server = createServer((req, res) => { void handler(req, res); });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    const post = (secret: string, path: string, body: unknown) => fetch(`${base}${path}`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${secret}` }, body: JSON.stringify(body),
    });
    try {
      const call = { server: 'fs', tool: 'read_file', arguments: { path: 'diary.txt' } };
      const hold = async () => {
        const r = await post(token, '/v1/tools/call', call);
        assert.equal(r.status, 202);
        return ((await r.json()) as { approval: { id: string } }).approval.id;
      };
      const declined = await hold();
      assert.equal((await post(approver, '/v1/approvals/decide', { id: declined, decision: 'decline' })).status, 200);
      assert.equal((await post(token, '/v1/tools/call', { ...call, approval_id: declined })).status, 403);
      assert.deepEqual(ran, [], 'nothing was read');
      const id = await hold();
      assert.equal((await post(approver, '/v1/approvals/decide', { id, decision: 'approve' })).status, 200);
      assert.equal((await post(token, '/v1/tools/call', { ...call, approval_id: id })).status, 200);
      assert.deepEqual(ran, [['read_file', { path: 'diary.txt' }]]);
      assert.equal((await post(token, '/v1/tools/call', { ...call, approval_id: id })).status, 403, 'used once');
      // The tool that is not on the list runs as before.
      assert.equal((await post(token, '/v1/tools/call', { server: 'fs', tool: 'write_file', arguments: {} })).status, 200);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it('answers 404 for the approval routes when the hook is off', async () => {
    const pool = { listTools: () => [], isReady: () => true, callTool: async () => ({}) } as unknown as McpHostPool;
    const handler = createGatewayHttpHandler(pool, token, { 'fs:write_file': 'write' });
    const server = createServer((req, res) => { void handler(req, res); });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const port = (server.address() as { port: number }).port;
    try {
      const r = await fetch(`http://127.0.0.1:${port}/v1/approvals`, { headers: { authorization: `Bearer ${approver}` } });
      assert.equal(r.status, 404);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});
